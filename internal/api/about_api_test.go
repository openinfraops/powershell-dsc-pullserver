package api

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"

	_ "modernc.org/sqlite"
)

// newAboutTestDB creates an in-memory SQLite DB with the single dsc_infra_info
// row the About handler reads: the stored db_version plus the persisted
// release-check columns (latest_release, latest_release_url, update_available,
// release_check_ok).
func newAboutTestDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", testutil.UniqueMemoryDSN(t))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { database.Close() })

	if _, err := database.Exec(`CREATE TABLE dsc_infra_info (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		db_version TEXT,
		latest_release TEXT,
		latest_release_url TEXT,
		update_available INTEGER DEFAULT 0,
		release_check_ok INTEGER DEFAULT 0,
		release_checked_at TIMESTAMP
	)`); err != nil {
		t.Fatalf("create dsc_infra_info: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO dsc_infra_info
		(id, db_version, latest_release, latest_release_url, update_available, release_check_ok)
		VALUES (1, '1.16.0', 'v1.18.0', 'https://github.com/openinfraops/powershell-dsc-pullserver/releases/tag/v1.18.0', 1, 1)`); err != nil {
		t.Fatalf("seed dsc_infra_info: %v", err)
	}
	return database
}

func setReleaseCheckEnabled(t *testing.T, enabled bool) {
	t.Helper()
	old := config.Current
	config.Current = &config.AppConfig{DSCPullServer: config.HTTPConfig{EnableReleaseCheck: enabled}}
	t.Cleanup(func() { config.Current = old })
}

// TestAboutAPIHandler_ReleaseCheckDisabled locks in that, when the scheduled
// release_check task is disabled, the About response hides the release info
// entirely (release_check_enabled=false, no latest_release/update_available),
// regardless of what is persisted in the DB.
func TestAboutAPIHandler_ReleaseCheckDisabled(t *testing.T) {
	database := newAboutTestDB(t)
	setReleaseCheckEnabled(t, false)

	rec := httptest.NewRecorder()
	AboutAPIHandler(database)(rec, httptest.NewRequest(http.MethodGet, "/api/v1/about", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	var body aboutResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body.BuildVersion == "" {
		t.Fatalf("build_version should be populated")
	}
	if body.ReleaseCheckEnabled {
		t.Fatalf("release_check_enabled = true, want false (task disabled)")
	}
	if body.LatestRelease != "" || body.LatestReleaseURL != "" || body.UpdateAvailable || body.ReleaseCheckOK {
		t.Fatalf("release info should be hidden when the task is disabled, got %+v", body)
	}
}

// TestAboutAPIHandler_ReleaseCheckEnabledUsesPersistedState locks in that, when
// the task is enabled, the About response reflects the persisted state (no live
// GitHub call) instead of the values computed client-side on each render.
func TestAboutAPIHandler_ReleaseCheckEnabledUsesPersistedState(t *testing.T) {
	database := newAboutTestDB(t)
	setReleaseCheckEnabled(t, true)

	rec := httptest.NewRecorder()
	AboutAPIHandler(database)(rec, httptest.NewRequest(http.MethodGet, "/api/v1/about", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	var body aboutResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !body.ReleaseCheckEnabled {
		t.Fatalf("release_check_enabled = false, want true (task enabled)")
	}
	if body.LatestRelease != "v1.18.0" {
		t.Fatalf("latest_release = %q, want v1.18.0", body.LatestRelease)
	}
	if body.LatestReleaseURL == "" {
		t.Fatalf("latest_release_url should be populated")
	}
	if !body.UpdateAvailable {
		t.Fatalf("update_available = false, want true (from persisted state)")
	}
	if !body.ReleaseCheckOK {
		t.Fatalf("release_check_ok = false, want true (from persisted state)")
	}
	if body.DBVersion != "1.16.0" {
		t.Fatalf("db_version = %q, want 1.16.0", body.DBVersion)
	}
}
