package api

import (
	"archive/zip"
	"bytes"
	"database/sql"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// moduleZipBytes builds a DSC module zip (a NuGet-style archive) from the given
// entries, writing it into a multipart form field named "nupkg".
func moduleUploadRequest(t *testing.T, token, filename string, zipBytes []byte) *http.Request {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, err := mw.CreateFormFile("nupkg", filename)
	if err != nil {
		t.Fatalf("create form file: %v", err)
	}
	if _, err := fw.Write(zipBytes); err != nil {
		t.Fatalf("write zip: %v", err)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("close multipart: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/modules/upload", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Authorization", "Token "+token)
	return req
}

// makeModuleZip creates a zip containing the supplied entries (name -> content).
func makeModuleZip(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("create zip entry %q: %v", name, err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatalf("write zip entry %q: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return buf.Bytes()
}

// psd1 returns a minimal .psd1 body with the given module version.
func psd1(version string) string {
	return "@{\nModuleVersion = '" + version + "'\n}\n"
}

func moduleRowCount(t *testing.T, db *sql.DB, name, version string) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM modules WHERE name = ? AND version = ?`, name, version).Scan(&n); err != nil {
		t.Fatalf("count modules: %v", err)
	}
	return n
}

// TestModuleUploadNonAdminForbidden: module publishing is admin-only, enforced
// inside the handler (the route carries no adminOnly).
func TestModuleUploadNonAdminForbidden(t *testing.T) {
	db := setupMigratedAPI(t)
	_, adminTok := seedUser(t, db, "admin@x.local", "admin")
	_, userTok := seedUser(t, db, "user@x.local", "user")

	zipBytes := makeModuleZip(t, map[string]string{"MyModule.psd1": psd1("1.0")})

	// Non-admin is refused before any body is processed.
	w := httptest.NewRecorder()
	ModuleUploadHandler(db)(w, moduleUploadRequest(t, userTok, "MyModule.nupkg", zipBytes))
	if w.Code != http.StatusForbidden {
		t.Fatalf("non-admin upload: status %d, want 403 (body=%s)", w.Code, w.Body.String())
	}

	// An admin is accepted.
	w2 := httptest.NewRecorder()
	ModuleUploadHandler(db)(w2, moduleUploadRequest(t, adminTok, "MyModule.nupkg", zipBytes))
	if w2.Code != http.StatusOK {
		t.Fatalf("admin upload: status %d, want 200 (body=%s)", w2.Code, w2.Body.String())
	}
}

// TestModuleUploadValid: a valid nupkg is processed, stored and returns 200.
func TestModuleUploadValid(t *testing.T) {
	db := setupMigratedAPI(t)
	_, adminTok := seedUser(t, db, "admin@x.local", "admin")

	zipBytes := makeModuleZip(t, map[string]string{"MyModule.psd1": psd1("1.0")})
	w := httptest.NewRecorder()
	ModuleUploadHandler(db)(w, moduleUploadRequest(t, adminTok, "MyModule.nupkg", zipBytes))
	if w.Code != http.StatusOK {
		t.Fatalf("valid upload: status %d (body=%s)", w.Code, w.Body.String())
	}
	if n := moduleRowCount(t, db, "MyModule", "1.0"); n != 1 {
		t.Fatalf("expected 1 stored module, got %d", n)
	}
}

// TestModuleUploadZipSlipRejected: an archive with a traversal / absolute entry
// name is refused and nothing is written.
func TestModuleUploadZipSlipRejected(t *testing.T) {
	db := setupMigratedAPI(t)
	_, adminTok := seedUser(t, db, "admin@x.local", "admin")

	for _, entryName := range []string{"../evil.psd1", "/abs/evil.psd1", `..\evil.psd1`} {
		zipBytes := makeModuleZip(t, map[string]string{entryName: psd1("1.0")})
		w := httptest.NewRecorder()
		ModuleUploadHandler(db)(w, moduleUploadRequest(t, adminTok, "Evil.nupkg", zipBytes))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("zip-slip entry %q: status %d, want 400 (body=%s)", entryName, w.Code, w.Body.String())
		}
	}
	if n := moduleRowCount(t, db, "evil", "1.0"); n != 0 {
		t.Fatalf("zip-slip must not write a module, got %d", n)
	}
}

// TestModuleUploadNonZipRejected: a body that is not a valid zip is refused.
func TestModuleUploadNonZipRejected(t *testing.T) {
	db := setupMigratedAPI(t)
	_, adminTok := seedUser(t, db, "admin@x.local", "admin")

	w := httptest.NewRecorder()
	ModuleUploadHandler(db)(w, moduleUploadRequest(t, adminTok, "NotAZip.nupkg", []byte("this is not a zip")))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("non-zip: status %d, want 400 (body=%s)", w.Code, w.Body.String())
	}
}

// TestModuleUploadDuplicateVersion: uploading the same name+version twice yields
// a 409 on the second attempt.
func TestModuleUploadDuplicateVersion(t *testing.T) {
	db := setupMigratedAPI(t)
	_, adminTok := seedUser(t, db, "admin@x.local", "admin")

	zipBytes := makeModuleZip(t, map[string]string{"Dup.psd1": psd1("2.0")})

	w := httptest.NewRecorder()
	ModuleUploadHandler(db)(w, moduleUploadRequest(t, adminTok, "Dup.nupkg", zipBytes))
	if w.Code != http.StatusOK {
		t.Fatalf("first upload: status %d (body=%s)", w.Code, w.Body.String())
	}

	w2 := httptest.NewRecorder()
	ModuleUploadHandler(db)(w2, moduleUploadRequest(t, adminTok, "Dup.nupkg", zipBytes))
	if w2.Code != http.StatusConflict {
		t.Fatalf("duplicate upload: status %d, want 409 (body=%s)", w2.Code, w2.Body.String())
	}
	if n := moduleRowCount(t, db, "Dup", "2.0"); n != 1 {
		t.Fatalf("expected a single stored module, got %d", n)
	}
}

// TestModuleUploadTooManyEntriesRejected: an archive with more entries than the
// bound is refused.
func TestModuleUploadTooManyEntriesRejected(t *testing.T) {
	db := setupMigratedAPI(t)
	_, adminTok := seedUser(t, db, "admin@x.local", "admin")

	entries := map[string]string{}
	// Exceed the 1000-entry bound; include the root .psd1 too.
	for i := 0; i < maxModuleZipEntries+1; i++ {
		entries["file_"+strconv.Itoa(i)+".txt"] = "x"
	}
	entries["Big.psd1"] = psd1("1.0")

	zipBytes := makeModuleZip(t, entries)
	w := httptest.NewRecorder()
	ModuleUploadHandler(db)(w, moduleUploadRequest(t, adminTok, "Big.nupkg", zipBytes))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("too many entries: status %d, want 400 (body=%s)", w.Code, w.Body.String())
	}
}

// TestModuleUploadOversizedArchiveRejected: a single entry whose decompressed
// size exceeds the per-entry bound (maxModuleZipEntryBytes) is refused, so a
// zip-bomb archive cannot exhaust memory. The modules are stored in the DB
// (zip_blob), so we assert the row count rather than the filesystem.
func TestModuleUploadOversizedArchiveRejected(t *testing.T) {
	db := setupMigratedAPI(t)
	_, adminTok := seedUser(t, db, "admin@x.local", "admin")

	// One entry larger than the decompression bound.
	big := string(bytes.Repeat([]byte("A"), maxModuleZipEntryBytes+1))
	zipBytes := makeModuleZip(t, map[string]string{"Bomb.psd1": big})
	w := httptest.NewRecorder()
	ModuleUploadHandler(db)(w, moduleUploadRequest(t, adminTok, "Bomb.nupkg", zipBytes))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("oversized archive: status %d, want 400 (body=%s)", w.Code, w.Body.String())
	}
	if n := moduleRowCount(t, db, "Bomb", "1.0"); n != 0 {
		t.Fatalf("oversized archive must not store a module (count=%d)", n)
	}
}

// TestModuleUploadPathSeparatorInName: a module name containing a path separator
// (a .psd1 nested in a subdirectory) is not accepted as a root module definition:
// the handler cannot derive the module name/version, so it refuses with 400 and
// nothing is stored.
func TestModuleUploadPathSeparatorInName(t *testing.T) {
	db := setupMigratedAPI(t)
	_, adminTok := seedUser(t, db, "admin@x.local", "admin")

	zipBytes := makeModuleZip(t, map[string]string{"Nested/Module.psd1": psd1("1.0")})
	w := httptest.NewRecorder()
	ModuleUploadHandler(db)(w, moduleUploadRequest(t, adminTok, "Module.nupkg", zipBytes))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("path-separator module name: status %d, want 400 (body=%s)", w.Code, w.Body.String())
	}
	if n := moduleRowCount(t, db, "Module", "1.0"); n != 0 {
		t.Fatalf("path-separator module name must not store a module (count=%d)", n)
	}
}

func TestModuleUploadManifestVersion(t *testing.T) {
	db := setupMigratedAPI(t)
	_, token := seedUser(t, db, "admin@x.local", "admin")
	for _, tc := range []struct{ file, manifest, body, name, version string }{
		{"A.nupkg", "A.psd1", "@{ ModuleVersion='1.2.3'; RequiredModules=@(@{ModuleVersion='4.0'}) }", "A", "1.2.3"},
		{"B.nupkg", "B.psd1", "@{ RequiredModules=@(\n@{ModuleVersion='4.0'}\n)\nModuleVersion='2.0' # release\n}", "B", "2.0"},
		{"My_Mod_1.0.zip", "", "", "My_Mod", "1.0"},
		{"Other_1.0.ZIP", "Real.PSD1", "\ufeff" + psd1("3.4.5.6"), "Real", "3.4.5.6"},
		{"Bad_1.0.zip", "Bad.psd1", psd1("latest"), "", ""},
		{"NoVersion.zip", "", "", "", ""},
		{"Bad_2.a.zip", "", "", "", ""},
		{"NoRoot.nupkg", "NoRoot.psd1", "@{ RequiredModules=@(@{ModuleVersion='2.0'}) }", "", ""},
	} {
		t.Run(tc.file, func(t *testing.T) {
			entries := map[string]string{"file.psm1": "# module"}
			if tc.manifest != "" {
				entries[tc.manifest] = tc.body
			}
			w := httptest.NewRecorder()
			ModuleUploadHandler(db)(w, moduleUploadRequest(t, token, tc.file, makeModuleZip(t, entries)))
			if tc.version == "" {
				if w.Code != http.StatusBadRequest {
					t.Fatalf("want 400, got %d: %s", w.Code, w.Body.String())
				}
			} else if w.Code != http.StatusOK || moduleRowCount(t, db, tc.name, tc.version) != 1 {
				t.Fatalf("expected %s %s, got %d: %s", tc.name, tc.version, w.Code, w.Body.String())
			}
		})
	}
	var rows int
	if err := db.QueryRow("SELECT COUNT(*) FROM modules").Scan(&rows); err != nil || rows != 4 {
		t.Fatalf("stored modules = %d, want 4: %v", rows, err)
	}
}

// Some modules have other .psd1 files at the root, such as translated messages.
func TestModuleUploadSeveralRootManifests(t *testing.T) {
	db := setupMigratedAPI(t)
	_, token := seedUser(t, db, "admin@x.local", "admin")
	messages := "ConvertFrom-StringData @'\nModuleVersionInUse=The version is in use.\n'@"
	for _, tc := range []struct {
		file    string
		entries map[string]string
		want    int
	}{
		{"PowerShellGet.nupkg", map[string]string{"PowerShellGet.psd1": psd1("2.2.5"), "PSGet.Resource.psd1": messages}, http.StatusOK},
		{"PackageManagement_1.4.7.zip", map[string]string{"PackageManagement.psd1": psd1("1.4.7"), "PackageManagement.Resources.psd1": messages, "Utilities.strings.psd1": messages}, http.StatusOK},
		{"Collision.zip", map[string]string{"Collision.psd1": psd1("1.0"), "a/b": "one", "a\\b": "two"}, http.StatusBadRequest},
		{"Two.nupkg", map[string]string{"One.psd1": psd1("1.0"), "Two.psd1": psd1("2.0")}, http.StatusBadRequest},
	} {
		t.Run(tc.file, func(t *testing.T) {
			w := httptest.NewRecorder()
			ModuleUploadHandler(db)(w, moduleUploadRequest(t, token, tc.file, makeModuleZip(t, tc.entries)))
			if w.Code != tc.want {
				t.Fatalf("got %d, want %d: %s", w.Code, tc.want, w.Body.String())
			}
		})
	}
	if moduleRowCount(t, db, "PowerShellGet", "2.2.5") != 1 || moduleRowCount(t, db, "PackageManagement", "1.4.7") != 1 {
		t.Fatal("the version must come from the real manifest")
	}
	if moduleRowCount(t, db, "One", "1.0")+moduleRowCount(t, db, "Two", "2.0") != 0 {
		t.Fatal("a refused archive must not be stored")
	}
}

// Compress-Archive in Windows PowerShell 5.1 writes "\" in the entry names.
func TestModuleUploadBackslashEntries(t *testing.T) {
	db := setupMigratedAPI(t)
	_, token := seedUser(t, db, "admin@x.local", "admin")
	for _, tc := range []struct {
		name, entry string
		want        int
	}{
		{"Good", `DSCResources\Res\Res.psm1`, http.StatusOK},
		{"NotRoot", `en-US\Other.psd1`, http.StatusOK},
		{"Parent", `..\evil.psm1`, http.StatusBadRequest},
		{"Absolute", `\evil.psm1`, http.StatusBadRequest},
		{"Colon", "file:stream", http.StatusBadRequest},
		{"Drive", `C:\evil.psm1`, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			archive := makeModuleZip(t, map[string]string{tc.name + ".psd1": psd1("1.0"), tc.entry: psd1("9.0")})
			w := httptest.NewRecorder()
			ModuleUploadHandler(db)(w, moduleUploadRequest(t, token, tc.name+"_1.0.zip", archive))
			if w.Code != tc.want {
				t.Fatalf("got %d, want %d: %s", w.Code, tc.want, w.Body.String())
			}
			stored := 0
			if tc.want == http.StatusOK {
				stored = 1
				var blob []byte
				if err := db.QueryRow("SELECT zip_blob FROM modules WHERE name = ?", tc.name).Scan(&blob); err != nil || !bytes.Equal(blob, archive) {
					t.Fatalf("stored ZIP must match original: %v", err)
				}
			}
			if n := moduleRowCount(t, db, tc.name, "1.0"); n != stored {
				t.Fatalf("stored %d modules, want %d", n, stored)
			}
		})
	}
}

// "tar -a -c -f module.zip ." starts the entry names with "./".
func TestModuleUploadDotSlashEntries(t *testing.T) {
	db := setupMigratedAPI(t)
	_, token := seedUser(t, db, "admin@x.local", "admin")
	for _, tc := range []struct {
		file, name string
		entries    map[string]string
		want       int
	}{
		// The version of the manifest wins: the manifest is seen as being at the root.
		{"Tar_9.9.zip", "Tar", map[string]string{"./": "", "./Tar.psd1": psd1("1.0"), "./DSCResources/a.psm1": "x"}, http.StatusOK},
		{"TarPkg.nupkg", "TarPkg", map[string]string{"./TarPkg.psd1": psd1("1.0")}, http.StatusOK},
		{"TarWin_9.9.zip", "TarWin", map[string]string{`.\TarWin.psd1`: psd1("1.0")}, http.StatusOK},
		{"Up.nupkg", "Up", map[string]string{"Up.psd1": psd1("1.0"), "./../evil.psm1": "x"}, http.StatusBadRequest},
		{"Abs.nupkg", "Abs", map[string]string{"Abs.psd1": psd1("1.0"), ".//evil.psm1": "x"}, http.StatusBadRequest},
		{"Twice.nupkg", "Twice", map[string]string{"Twice.psd1": psd1("1.0"), "a.psm1": "x", "./a.psm1": "y"}, http.StatusBadRequest},
	} {
		t.Run(tc.file, func(t *testing.T) {
			w := httptest.NewRecorder()
			ModuleUploadHandler(db)(w, moduleUploadRequest(t, token, tc.file, makeModuleZip(t, tc.entries)))
			if w.Code != tc.want {
				t.Fatalf("got %d, want %d: %s", w.Code, tc.want, w.Body.String())
			}
			stored := 0
			if tc.want == http.StatusOK {
				stored = 1
			}
			if n := moduleRowCount(t, db, tc.name, "1.0"); n != stored {
				t.Fatalf("stored %d modules, want %d", n, stored)
			}
		})
	}
}

// When the database refuses the module, the server must not say that it is stored.
func TestModuleUploadStorageError(t *testing.T) {
	for _, tc := range []struct{ name, statement string }{
		{"insertion", `CREATE TRIGGER refuse BEFORE INSERT ON modules BEGIN SELECT RAISE(ABORT, 'disk full'); END`},
		{"duplicate check", `DROP TABLE modules`},
	} {
		for _, file := range []string{"Fail_1.0.nupkg", "Fail_1.0.zip"} {
			t.Run(tc.name+" "+file, func(t *testing.T) {
				db := setupMigratedAPI(t)
				_, token := seedUser(t, db, "admin@x.local", "admin")
				if _, err := db.Exec(tc.statement); err != nil {
					t.Fatal(err)
				}
				w := httptest.NewRecorder()
				ModuleUploadHandler(db)(w, moduleUploadRequest(t, token, file, makeModuleZip(t, map[string]string{"Fail.psd1": psd1("1.0")})))
				if w.Code != http.StatusInternalServerError {
					t.Errorf("status %d, want 500", w.Code)
				}
				if body := w.Body.String(); strings.Contains(body, "processed") || strings.Contains(body, "disk full") {
					t.Errorf("body: %q", body)
				}
				var audits int
				if err := db.QueryRow(`SELECT COUNT(*) FROM audit WHERE target = 'module'`).Scan(&audits); err != nil {
					t.Fatal(err)
				}
				if audits != 0 {
					t.Errorf("%d audit entries for a module that is not stored", audits)
				}
			})
		}
	}
}
