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

	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"
)

// Helper: extract module name/version from .psd1
func extractModuleInfo(psd1Content string) (name, version string) {
	name, version = "", ""
	lines := strings.Split(psd1Content, "\n")
	for _, line := range lines {
		l := strings.ToLower(line)
		if strings.Contains(l, "moduleversion") {
			parts := strings.SplitN(line, "=", 2)
			if len(parts) == 2 {
				version = strings.TrimSpace(parts[1])
				version = strings.Trim(version, "'\"")
			}
		}
	}
	// Module name = the .psd1 file name (to be passed as a parameter if needed)
	// Here, fall back to "Unknown" if not found
	if name == "" {
		name = "Unknown"
	}
	return name, version
}

// Decompression bounds for module archives (anti zip-bomb) and entry count. A
// legitimate archive (DSC module) is a few MB; these values block a compressed
// archive that decompresses arbitrarily.
const (
	maxModuleZipEntries    = 1000
	maxModuleZipEntryBytes = 20 << 20 // 20 MiB per entry
	maxModuleZipTotalBytes = 64 << 20 // 64 MiB total uncompressed
)

// unsafeZipEntryName reports whether an archive entry name is dangerous
// (directory traversal `..`, absolute path, backslash), to avoid a zip-slip on
// the client side when the archive is redistributed.
func unsafeZipEntryName(name string) bool {
	return strings.Contains(name, "..") || strings.Contains(name, "\\") ||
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

// handleZip stores a native DSC .zip archive as-is, deriving the module name and
// version from the file name (base[_version].zip). It returns true when the zip
// was stored (a response has been written); it returns false when the upload is
// not a zip, or when the INSERT failed (in which case the caller falls back to
// the nupkg processing path).
func (f *moduleUploadFlow) handleZip() bool {
	if !strings.HasSuffix(strings.ToLower(f.r.MultipartForm.File["nupkg"][0].Filename), ".zip") {
		return false
	}
	zipName := f.r.MultipartForm.File["nupkg"][0].Filename
	base := strings.TrimSuffix(zipName, ".zip")
	name := base
	version := ""
	if strings.Contains(base, "_") {
		parts := strings.SplitN(base, "_", 2)
		name = parts[0]
		version = parts[1]
	}
	// (Removed the temporary zip backup)
	slog.Debug(fmt.Sprintf("[DEBUG] Zip size: %d", len(f.nupkgBytes)))
	slog.Debug(fmt.Sprintf("[DEBUG] name: %s, version: %s", name, version))
	slog.Debug("[DEBUG] Checksum...")
	sha := sha256.Sum256(f.nupkgBytes)
	checksum := strings.ToUpper(fmt.Sprintf("%x", sha[:]))
	slog.Debug("[DEBUG] DB insert...")
	_, err := f.db.Exec(`INSERT INTO modules (name, version, checksum, zip_blob) VALUES (?, ?, ?, ?)`, name, version, checksum, f.nupkgBytes)
	// Audit log for zip upload
	if err == nil {
		user := currentUserEmail(f.r, f.db)
		// Try to load driver name for audit
		driverName := config.Current.Database.Driver
		if driverName != "" {
			// Insert audit log (uses the same InsertAudit path as the .nupkg case,
			// so the entry matches the real `audit` table schema).
			_ = store.InsertAudit(f.db, driverName, user, "create", "module", fmt.Sprintf("Added module: %s v%s (zip)", name, version), "")
		}
		f.w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintf(f.w, "Module %s v%s uploaded and processed as zip.\n", name, version)
		return true
	}
	return false
}

// readNupkgModuleFiles opens the zip archive, iterates its entries (skipping
// NuGet metadata, rejecting traversal and bounding the decompression), and
// returns the extracted files plus the root .psd1 name/content. It writes a
// response and returns ok=false on an invalid entry or archive.
func (f *moduleUploadFlow) readNupkgModuleFiles() (map[string][]byte, string, string, bool) {
	slog.Debug("[DEBUG] zip.NewReader...")
	zipReader, err := zip.NewReader(bytes.NewReader(f.nupkgBytes), int64(len(f.nupkgBytes)))
	if err != nil {
		f.w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintf(f.w, "Not a valid zip: %v\n", err)
		return nil, "", "", false
	}
	moduleFiles := make(map[string][]byte)
	psd1Name := ""
	psd1Content := ""
	slog.Debug("[DEBUG] Loop zip files...")
	if len(zipReader.File) > maxModuleZipEntries {
		http.Error(f.w, "Archive contains too many entries", http.StatusBadRequest)
		return nil, "", "", false
	}
	var totalDecompressed int64
	for _, file := range zipReader.File {
		// Exclude useless NuGet files
		lower := strings.ToLower(file.Name)
		if strings.HasSuffix(lower, ".nuspec") ||
			lower == "[content_types].xml" ||
			strings.HasPrefix(lower, "_rels/") ||
			strings.HasPrefix(lower, "package/") {
			continue
		}
		// Reject dangerous entry names (directory traversal).
		if unsafeZipEntryName(file.Name) {
			http.Error(f.w, "Archive contains an unsafe entry name", http.StatusBadRequest)
			return nil, "", "", false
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
		moduleFiles[file.Name] = fileBytes
		// Look for the .psd1 at the root
		if strings.HasSuffix(file.Name, ".psd1") && !strings.Contains(file.Name, "/") {
			psd1Name = file.Name
			psd1Content = string(fileBytes)
			slog.Debug(fmt.Sprintf("[DEBUG] Found root psd1: %s", psd1Name))
		}
	}
	return moduleFiles, psd1Name, psd1Content, true
}

// extractModuleInfoFromPsd1 parses the module name and version from the root
// .psd1 content.
func extractModuleInfoFromPsd1(psd1Name, psd1Content string) (name, version string) {
	if psd1Name != "" {
		name = strings.TrimSuffix(filepath.Base(psd1Name), ".psd1")
		version = ""
		lines := strings.Split(psd1Content, "\n")
		for _, line := range lines {
			l := strings.ToLower(line)
			if strings.Contains(l, "moduleversion") {
				parts := strings.SplitN(line, "=", 2)
				if len(parts) == 2 {
					version = strings.TrimSpace(parts[1])
					version = strings.Trim(version, "'\"")
				}
			}
		}
	}
	return name, version
}

// processNupkg decompresses the uploaded nupkg/zip, extracts the module name and
// version from the root .psd1, re-packs the module and stores it. (Removed the
// temporary zip backup.)
func (f *moduleUploadFlow) processNupkg() {
	moduleFiles, psd1Name, psd1Content, ok := f.readNupkgModuleFiles()
	if !ok {
		return
	}
	slog.Debug("[DEBUG] ExtractModuleInfo...")
	name, version := extractModuleInfoFromPsd1(psd1Name, psd1Content)
	if name == "" || version == "" {
		http.Error(f.w, "Module info not found in root psd1", http.StatusBadRequest)
		return
	}
	// Check whether the module already exists
	var count int
	err := f.db.QueryRow(`SELECT COUNT(*) FROM modules WHERE name = ? AND version = ?`, name, version).Scan(&count)
	if err == nil && count > 0 {
		http.Error(f.w, "This module and version already exist.", http.StatusConflict)
		return
	}
	// Check whether the module already exists (duplicate guard, original logic)
	err = f.db.QueryRow(`SELECT COUNT(*) FROM modules WHERE name = ? AND version = ?`, name, version).Scan(&count)
	if err == nil && count > 0 {
		http.Error(f.w, "This module and version already exist.", http.StatusConflict)
		return
	}
	slog.Debug("[DEBUG] Rezip DSC format...")
	var buf bytes.Buffer
	zipWriter := zip.NewWriter(&buf)
	//dscRoot := version
	for path, data := range moduleFiles {
		// Put all files in the root folder NomModule_Version/Version/
		//newPath :=  dscRoot + "/" + path
		fileW, _ := zipWriter.Create(path)
		fileW.Write(data)
	}
	zipWriter.Close()
	zipBytes := buf.Bytes()
	// (Removed the temporary zip backup)
	slog.Debug(fmt.Sprintf("[DEBUG] Number of extracted files: %d, zipBytes size: %d", len(moduleFiles), len(zipBytes)))
	slog.Debug("[DEBUG] Checksum...")
	sha := sha256.Sum256(zipBytes)
	checksum := strings.ToUpper(fmt.Sprintf("%x", sha[:]))
	slog.Debug("[DEBUG] DB insert...")
	_, err = f.db.Exec(`INSERT INTO modules (name, version, checksum, zip_blob) VALUES (?, ?, ?, ?)`, name, version, checksum, zipBytes)
	f.w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintf(f.w, "Module %s v%s uploaded and processed.\n", name, version)
	// Audit log for nupkg upload
	user := currentUserEmail(f.r, f.db)
	// Try to load driver name for audit
	driverName := config.Current.Database.Driver
	if driverName != "" {
		_ = store.InsertAudit(f.db, driverName, user, "create", "module", fmt.Sprintf("Added module: %s v%s (nupkg)", name, version), "")
	}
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
		// If the uploaded file is a native DSC .zip, store it as-is.
		if f.handleZip() {
			return
		}
		// Otherwise, process the nupkg as before.
		f.processNupkg()
	}
}
