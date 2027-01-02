package api

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"io"
	"io/ioutil"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// Decompression bounds for module archives (anti zip-bomb) and entry count. A
// legitimate archive (DSC module) is a few MB; these values block a compressed
// archive that decompresses arbitrarily.
const (
	maxModuleZipEntries    = 1000
	maxModuleZipEntryBytes = 20 << 20 // 20 MiB per entry
	maxModuleZipTotalBytes = 64 << 20 // 64 MiB total uncompressed
)

// unsafeZipEntryName reports whether an archive entry name is dangerous
// (directory traversal `..`, absolute path, drive prefix), to avoid a zip-slip on
// the client side when the archive is redistributed.
func unsafeZipEntryName(name string) bool {
	return strings.Contains(name, "..") || strings.ContainsAny(name, "\\:") ||
		strings.HasPrefix(name, "/") || strings.HasPrefix(name, "./") ||
		strings.HasPrefix(name, "../")
}

// Handler: upload nupkg, process, store as DSC module
// moduleUploadFlow carries the request context for a module upload so the body
// can be decomposed into focused steps (F23: pure extraction, no logic change).
type moduleUploadFlow struct {
	w          http.ResponseWriter
	r          *http.Request
	db         *sql.DB
	nupkgBytes []byte
}

// readUpload parses the multipart body and reads the uploaded file bytes. It
// writes a response and returns false on a malformed body.
func (f *moduleUploadFlow) readUpload() bool {
	slog.Debug("[DEBUG] ParseMultipartForm...")
	err := f.r.ParseMultipartForm(32 << 20)
	if err != nil {
		f.w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintf(f.w, "Invalid form: %v\n", err)
		return false
	}
	slog.Debug("[DEBUG] FormFile...")
	file, _, err := f.r.FormFile("nupkg")
	if err != nil {
		f.w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintf(f.w, "File error: %v\n", err)
		return false
	}
	defer file.Close()
	slog.Debug("[DEBUG] ReadAll file...")
	nupkgBytes, err := ioutil.ReadAll(file)
	if err != nil {
		f.w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprintf(f.w, "Read error: %v\n", err)
		return false
	}
	f.nupkgBytes = nupkgBytes
	return true
}

// storeModule stores the archive of a module and answers the request. The success
// message and the audit entry are only written once the module is stored.
func (f *moduleUploadFlow) storeModule(name, version string, archive []byte, isZip bool) {
	sha := sha256.Sum256(archive)
	checksum := strings.ToUpper(fmt.Sprintf("%x", sha[:]))
	slog.Debug("[MODULE] Storing", "name", name, "version", version, "size", len(archive))
	if _, err := f.db.Exec(`INSERT INTO modules (name, version, checksum, zip_blob) VALUES (?, ?, ?, ?)`, name, version, checksum, archive); err != nil {
		f.storageError(name, version, err)
		return
	}
	format, message := "nupkg", "uploaded and processed."
	if isZip {
		format, message = "zip", "uploaded and processed as zip."
	}
	if driverName := config.Current.Database.Driver; driverName != "" {
		_ = store.InsertAudit(f.db, driverName, currentUserEmail(f.r, f.db), "create", "module", fmt.Sprintf("Added module: %s v%s (%s)", name, version, format), auth.ClientIP(f.r, config.Current.WebUI.TrustedProxies))
	}
	f.w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintf(f.w, "Module %s v%s %s\n", name, version, message)
}

// storageError logs the reason and answers that the module was not stored.
func (f *moduleUploadFlow) storageError(name, version string, err error) {
	slog.Error("[MODULE] Could not store the module", "name", name, "version", version, "error", err)
	http.Error(f.w, "Could not store module", http.StatusInternalServerError)
}

// repackModule builds the archive that the nodes download from the files of a .nupkg.
func repackModule(moduleFiles map[string][]byte) ([]byte, error) {
	var buf bytes.Buffer
	zipWriter := zip.NewWriter(&buf)
	for path, data := range moduleFiles {
		fileW, err := zipWriter.Create(path)
		if err != nil {
			return nil, err
		}
		if _, err := fileW.Write(data); err != nil {
			return nil, err
		}
	}
	if err := zipWriter.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// readModuleFiles opens the zip archive, iterates its entries (skipping
// NuGet metadata, rejecting traversal and bounding the decompression), and
// returns the extracted files plus the module name and version. It writes a
// response and returns ok=false on an invalid entry or archive.
func (f *moduleUploadFlow) readModuleFiles() (map[string][]byte, string, string, bool) {
	slog.Debug("[DEBUG] zip.NewReader...")
	zipReader, err := zip.NewReader(bytes.NewReader(f.nupkgBytes), int64(len(f.nupkgBytes)))
	if err != nil {
		f.w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintf(f.w, "Not a valid zip: %v\n", err)
		return nil, "", "", false
	}
	moduleFiles := make(map[string][]byte)
	var moduleName, version string
	var hasRootPSD1 bool
	slog.Debug("[DEBUG] Loop zip files...")
	if len(zipReader.File) > maxModuleZipEntries {
		http.Error(f.w, "Archive contains too many entries", http.StatusBadRequest)
		return nil, "", "", false
	}
	var totalDecompressed int64
	for _, file := range zipReader.File {
		// Windows PowerShell 5.1 uses backslashes in Compress-Archive entries.
		// "tar -a -c -f module.zip ." starts each name with "./", and adds "./" itself.
		name := strings.TrimPrefix(strings.ReplaceAll(file.Name, "\\", "/"), "./")
		if name == "" && file.Name != "" {
			continue
		}
		// Reject dangerous entry names (directory traversal).
		if unsafeZipEntryName(name) {
			http.Error(f.w, "Archive contains an unsafe entry name", http.StatusBadRequest)
			return nil, "", "", false
		}
		// Exclude useless NuGet files
		lower := strings.ToLower(name)
		if strings.HasSuffix(lower, ".nuspec") ||
			lower == "[content_types].xml" ||
			strings.HasPrefix(lower, "_rels/") ||
			strings.HasPrefix(lower, "package/") {
			continue
		}
		fileReader, err := file.Open()
		if err != nil {
			http.Error(f.w, "Error reading archive entry", http.StatusBadRequest)
			return nil, "", "", false
		}
		// Bound the decompression of each entry (anti zip-bomb).
		fileBytes, err := ioutil.ReadAll(io.LimitReader(fileReader, maxModuleZipEntryBytes+1))
		fileReader.Close()
		if err != nil {
			http.Error(f.w, "Error reading archive entry", http.StatusBadRequest)
			return nil, "", "", false
		}
		if len(fileBytes) > maxModuleZipEntryBytes {
			http.Error(f.w, "Archive entry too large", http.StatusBadRequest)
			return nil, "", "", false
		}
		totalDecompressed += int64(len(fileBytes))
		if totalDecompressed > maxModuleZipTotalBytes {
			http.Error(f.w, "Archive too large after decompression", http.StatusBadRequest)
			return nil, "", "", false
		}
		if _, exists := moduleFiles[name]; exists {
			http.Error(f.w, "Duplicate archive entry", http.StatusBadRequest)
			return nil, "", "", false
		}
		moduleFiles[name] = fileBytes
		if strings.HasSuffix(lower, ".psd1") && !strings.Contains(name, "/") {
			hasRootPSD1 = true
			// Resource dictionaries can sit beside the module manifest.
			candidate, v := extractModuleInfoFromPsd1(name, string(fileBytes))
			if v == "" {
				continue
			}
			if version != "" {
				http.Error(f.w, "Multiple root module manifests", http.StatusBadRequest)
				return nil, "", "", false
			}
			moduleName, version = candidate, v
		}
	}
	if hasRootPSD1 && (moduleName == "" || version == "") {
		http.Error(f.w, "Missing or invalid module name or version", http.StatusBadRequest)
		return nil, "", "", false
	}
	return moduleFiles, moduleName, version, true
}

// processUpload validates the module identity before writing either archive format.
func (f *moduleUploadFlow) processUpload() {
	moduleFiles, name, version, ok := f.readModuleFiles()
	if !ok {
		return
	}
	slog.Debug("[DEBUG] ExtractModuleInfo...")
	filename := f.r.MultipartForm.File["nupkg"][0].Filename
	isZip := strings.EqualFold(filepath.Ext(filename), ".zip")
	if isZip && name == "" {
		base := strings.TrimSuffix(filename, filepath.Ext(filename))
		if i := strings.LastIndexByte(base, '_'); i > 0 {
			name, version = base[:i], base[i+1:]
		}
	}
	if name == "" || !moduleVersionPattern.MatchString(version) {
		http.Error(f.w, "Missing or invalid module name or version", http.StatusBadRequest)
		return
	}
	// Check whether the module already exists
	var count int
	err := f.db.QueryRow(`SELECT COUNT(*) FROM modules WHERE name = ? AND version = ?`, name, version).Scan(&count)
	if err != nil {
		f.storageError(name, version, err)
		return
	}
	if count > 0 {
		http.Error(f.w, "This module and version already exist.", http.StatusConflict)
		return
	}
	archive := f.nupkgBytes // a .zip is stored unchanged
	if !isZip {
		if archive, err = repackModule(moduleFiles); err != nil {
			f.storageError(name, version, err)
			return
		}
	}
	f.storeModule(name, version, archive, isZip)
}

// ModuleUploadHandler handles the upload of a DSC module (nupkg or native zip),
// processing and storing it as a DSC module. Access is restricted to admins; the
// multipart body size is bounded to prevent memory exhaustion.
func ModuleUploadHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Access control: module publishing is reserved to admins, regardless of
		// the format (native zip or nupkg). The check must be done BEFORE any
		// branch (previously the .zip path bypassed it).
		if !auth.IsAdmin(r, db) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}
		// Bound the total size of the multipart body (nupkg/zip) to prevent memory
		// exhaustion. ParseMultipartForm(32<<20) only sets the in-memory threshold,
		// not the maximum body size.
		r.Body = http.MaxBytesReader(w, r.Body, maxUploadRequestBody)

		f := &moduleUploadFlow{w: w, r: r, db: db}
		if !f.readUpload() {
			return
		}
		f.processUpload()
	}
}
