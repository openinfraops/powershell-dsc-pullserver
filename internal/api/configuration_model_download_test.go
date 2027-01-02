package api

import (
	"database/sql"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

// setupConfigurationModelDownloadDB creates an in-memory SQLite DB with the
// configuration_model table matching the columns read by GetConfigurationModel.
func setupConfigurationModelDownloadDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", testutil.UniqueMemoryDSN(t))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { database.Close() })

	_, err = database.Exec(`CREATE TABLE configuration_model (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT,
		original_name TEXT,
		previous_id INTEGER,
		uploaded_by TEXT,
		mof_file BLOB,
		mof_sha256 TEXT,
		upload_date TIMESTAMP,
		last_usage TIMESTAMP
	)`)
	if err != nil {
		t.Fatalf("create configuration_model table: %v", err)
	}
	return database
}

func seedConfigurationModel(t *testing.T, database *sql.DB, name string, mof []byte) int64 {
	t.Helper()
	res, err := database.Exec(
		`INSERT INTO configuration_model (name, uploaded_by, mof_file, upload_date) VALUES (?, ?, ?, ?)`,
		name, "admin@example.com", mof, "2026-12-15 10:00:00")
	if err != nil {
		t.Fatalf("seed configuration_model: %v", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("last id: %v", err)
	}
	return id
}

// TestDownloadConfigurationModelHandler_NoXSSOnMofDownload verifies that the
// MOF download endpoint serves the stored blob as a non-rendered binary
// attachment (application/octet-stream + nosniff) and never reflects
// user-controlled content as HTML, closing the SAST finding on w.Write.
func TestDownloadConfigurationModelHandler_NoXSSOnMofDownload(t *testing.T) {
	mof := []byte("instance of MSFT_RoleResource as $RR { Name = 'Web-Server'; }")
	database := setupConfigurationModelDownloadDB(t)
	id := seedConfigurationModel(t, database, "web-server", mof)
	testutil.InjectShared(t, database, false)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/configuration_models/"+strconv.FormatInt(id, 10)+"/download", nil)
	rec := httptest.NewRecorder()
	DownloadConfigurationModelHandler(database)(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/octet-stream" {
		t.Fatalf("expected Content-Type application/octet-stream, got %q", ct)
	}
	if nosniff := rec.Header().Get("X-Content-Type-Options"); nosniff != "nosniff" {
		t.Fatalf("expected X-Content-Type-Options nosniff, got %q", nosniff)
	}
	if !strings.HasPrefix(rec.Header().Get("Content-Disposition"), "attachment; filename=\"web-server.mof\"") {
		t.Fatalf("unexpected Content-Disposition: %q", rec.Header().Get("Content-Disposition"))
	}
	if string(rec.Body.Bytes()) != string(mof) {
		t.Fatalf("unexpected body: %q", rec.Body.String())
	}
}

// TestDownloadConfigurationModelHandler_SanitizesFilename verifies that an
// injected carriage-return/line-feed in the model name never reaches the
// Content-Disposition header, and the fallback name is used when everything is
// stripped.
func TestDownloadConfigurationModelHandler_SanitizesFilename(t *testing.T) {
	database := setupConfigurationModelDownloadDB(t)
	testutil.InjectShared(t, database, false)

	// CR/LF injection attempt inside the model name (header/response splitting).
	id := seedConfigurationModel(t, database, "evil\r\nX-Injected: 1", []byte("data"))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/configuration_models/"+strconv.FormatInt(id, 10)+"/download", nil)
	rec := httptest.NewRecorder()
	DownloadConfigurationModelHandler(database)(rec, req)

	cd := rec.Header().Get("Content-Disposition")
	// The real guarantee: no line break may reach the wire, so an injected CR/LF
	// cannot open a second header line. Once stripped, the leftover text is held
	// inside a single quoted filename token and is harmless.
	if strings.ContainsAny(cd, "\r\n") {
		t.Fatalf("Content-Disposition contains line break (header splitting): %q", cd)
	}
	if !strings.Contains(cd, "X-Injected") {
		t.Fatalf("expected stripped name text inside the quoted filename, got %q", cd)
	}
	if !strings.HasSuffix(cd, ".mof\"") {
		t.Fatalf("filename not properly quoted/terminated: %q", cd)
	}

	// Name that sanitizes to nothing -> safe fallback.
	id2 := seedConfigurationModel(t, database, "\r\n\"", []byte("data"))
	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/configuration_models/"+strconv.FormatInt(id2, 10)+"/download", nil)
	rec2 := httptest.NewRecorder()
	DownloadConfigurationModelHandler(database)(rec2, req2)

	cd2 := rec2.Header().Get("Content-Disposition")
	if !strings.HasPrefix(cd2, "attachment; filename=\"configuration.mof\"") {
		t.Fatalf("expected fallback filename, got %q", cd2)
	}
}
