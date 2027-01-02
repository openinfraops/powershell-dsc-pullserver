package api

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/cryptosecret"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// testCredKey returns the credential-encryption key used by these tests, so the
// handler runs with the same fail-closed setup as production (the key is always
// configured at startup).
func testCredKey(t *testing.T) []byte {
	t.Helper()
	key, err := cryptosecret.DeriveKey("test-credential-encryption-key")
	if err != nil {
		t.Fatalf("derive test credential key: %v", err)
	}
	return key
}

// schedulerConfigDB creates an in-memory SQLite DB with the configuration_repo_settings
// table (id=1) and injects the shared DB / AppConfig (driver=sqlite, cert validation
// off) so SchedulerConfigAPIHandler can run.
func schedulerConfigDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", testutil.UniqueMemoryDSN(t))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() {
		database.Close()
		store.SetShared(nil)
	})
	testutil.MustExec(t, database, `CREATE TABLE configuration_repo_settings (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		enabled INTEGER NOT NULL DEFAULT 0,
		repository_url TEXT NOT NULL DEFAULT '',
		branch TEXT NOT NULL DEFAULT 'main',
		checkout_directory TEXT NOT NULL DEFAULT 'data/configuration-repository',
		compiler_script TEXT NOT NULL DEFAULT 'scripts/Compile-Configurations.ps1',
		powershell_executable TEXT NOT NULL DEFAULT 'pwsh',
		repository_username TEXT NOT NULL DEFAULT '',
		repository_password TEXT NOT NULL DEFAULT '',
		sync_interval_mins INTEGER NOT NULL DEFAULT 60,
		compile_on_node_registration INTEGER NOT NULL DEFAULT 0,
		legacy_imported INTEGER NOT NULL DEFAULT 0,
		updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`)
	testutil.MustExec(t, database, `INSERT INTO configuration_repo_settings (id, repository_password) VALUES (1, ?)`, "orig-secret")

	oldShared := store.Shared()
	oldCfg := config.Current
	t.Cleanup(func() {
		store.SetShared(oldShared)
		config.Current = oldCfg
		store.SetCredentialEncryptionKey(nil)
	})
	store.SetShared(database)
	store.SetCredentialEncryptionKey(testCredKey(t))
	config.Current = &config.AppConfig{
		Database:      config.DBConfig{Driver: "sqlite"},
		DSCPullServer: config.HTTPConfig{},
	}
	return database
}

// TestSchedulerConfigAPI_GETDoesNotLeakRepoPassword verifies GET never returns
// the real Git repository password: it only returns a masked placeholder, so the
// secret cannot leak via API responses, browser history, proxy logs or XSS.
func TestSchedulerConfigAPI_GETDoesNotLeakRepoPassword(t *testing.T) {
	database := schedulerConfigDB(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/scheduler/config", nil)
	rec := httptest.NewRecorder()
	SchedulerConfigAPIHandler(database)(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	var body map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if strings.Contains(rec.Body.String(), "orig-secret") {
		t.Fatalf("GET response leaked the repository password: %s", rec.Body.String())
	}
	pwd, _ := body["configuration_repo_password"].(string)
	if pwd != maskedRepoPassword {
		t.Fatalf("expected masked placeholder %q, got %q", maskedRepoPassword, pwd)
	}
}

// TestSchedulerConfigAPI_GETNoPasswordSet verifies that when no password is
// configured, GET returns an empty (not a fake) placeholder.
func TestSchedulerConfigAPI_GETNoPasswordSet(t *testing.T) {
	database := schedulerConfigDB(t)
	testutil.MustExec(t, database, `UPDATE configuration_repo_settings SET repository_password = '' WHERE id = 1`)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/scheduler/config", nil)
	rec := httptest.NewRecorder()
	SchedulerConfigAPIHandler(database)(rec, req)

	var body map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if pwd, _ := body["configuration_repo_password"].(string); pwd != "" {
		t.Fatalf("expected empty password when none configured, got %q", pwd)
	}
}

// schedulerConfigPUTPayload returns a valid PUT body (passes the handler's
// validation) with the given repository password.
func schedulerConfigPUTPayload(password string) string {
	return `{
		"enable_report_auto_cleanup": true,
		"report_retention_days": 30,
		"report_cleanup_interval_mins": 60,
		"enable_release_check": true,
		"release_check_interval_mins": 1440,
		"enable_log_rotation": true,
		"log_rotate_max_size_mb": 10,
		"log_rotate_max_backups": 5,
		"log_rotate_max_age_days": 30,
		"enable_configuration_repo_sync": true,
		"configuration_repo_sync_interval_mins": 60,
		"configuration_repo_url": "https://example.com/repo.git",
		"configuration_repo_branch": "main",
		"configuration_repo_directory": "data/repo",
		"configuration_compiler_script": "scripts/Compile.ps1",
		"configuration_repo_username": "alice",
		"configuration_repo_password": ` + jsonEncode(password) + `
	}`
}

func jsonEncode(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// TestSchedulerConfigAPI_PUTPreservesExistingPassword verifies the edit flow does
// not wipe the stored secret: a PUT carrying the masked placeholder (echoed back
// by the form) or an empty field keeps the existing password, while a genuine new
// password is persisted.
func TestSchedulerConfigAPI_PUTPreservesExistingPassword(t *testing.T) {
	database := schedulerConfigDB(t)

	// Point the config write at a temp file so the PUT never touches the real one.
	configPath := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(configPath, []byte(`{"dsc_pullserver":{}}`), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}
	t.Setenv("DSC_CONFIG", configPath)

	put := func(password string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPut, "/api/v1/scheduler/config", strings.NewReader(schedulerConfigPUTPayload(password)))
		rec := httptest.NewRecorder()
		SchedulerConfigAPIHandler(database)(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("PUT with password %q: expected 204, got %d (body: %s)", password, rec.Code, rec.Body.String())
		}
	}

	stored := func() string {
		t.Helper()
		var raw string
		if err := database.QueryRow(`SELECT repository_password FROM configuration_repo_settings WHERE id = 1`).Scan(&raw); err != nil {
			t.Fatalf("query stored password: %v", err)
		}
		// The credential is encrypted at rest; decrypt it to assert the value.
		plain, err := cryptosecret.Decrypt(testCredKey(t), raw)
		if err != nil {
			t.Fatalf("decrypt stored password: %v", err)
		}
		return plain
	}

	// Masked placeholder (form echoes it back) must keep "orig-secret".
	put(maskedRepoPassword)
	if got := stored(); got != "orig-secret" {
		t.Fatalf("masked placeholder replaced the stored password: got %q, want %q", got, "orig-secret")
	}

	// Empty field must also keep the existing secret.
	put("")
	if got := stored(); got != "orig-secret" {
		t.Fatalf("empty password wiped the stored password: got %q, want %q", got, "orig-secret")
	}

	// A genuine new password is persisted.
	put("new-secret-456")
	if got := stored(); got != "new-secret-456" {
		t.Fatalf("new password not persisted: got %q, want %q", got, "new-secret-456")
	}
}
