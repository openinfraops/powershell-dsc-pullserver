package api

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"

	_ "modernc.org/sqlite"
)

// newLoginOracleTestDB creates an in-memory SQLite DB with the columns
// LoginHandler reads (id, password_hash, source, role, is_active) and the audit
// table written on a failed login.
func newLoginOracleTestDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", testutil.UniqueMemoryDSN(t))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { database.Close() })
	stmts := []string{
		`CREATE TABLE users (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			first_name TEXT NOT NULL,
			last_name TEXT NOT NULL,
			email TEXT NOT NULL UNIQUE,
			password_hash TEXT NOT NULL,
			is_active BOOLEAN DEFAULT 1,
			source TEXT DEFAULT 'local',
			role TEXT DEFAULT 'user'
		)`,
		`CREATE TABLE audit (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_email TEXT,
			action TEXT,
			target TEXT,
			details TEXT,
			before_value TEXT,
			after_value TEXT,
			ip_address TEXT,
			created_at TIMESTAMP
		)`,
	}
	for _, s := range stmts {
		if _, err := database.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}
	return database
}

// setLoginOracleAppConfig installs an AppConfig with the sqlite driver and no
// trusted proxies so ClientIP uses the direct peer.
func setLoginOracleAppConfig(t *testing.T) {
	t.Helper()
	old := config.Current
	config.Current = &config.AppConfig{
		Database: config.DBConfig{Driver: "sqlite"},
		WebUI:    config.HTTPConfig{TrustedProxies: []string{}},
	}
	t.Cleanup(func() { config.Current = old })
}

func loginOracleRequest(t *testing.T, database *sql.DB, username string) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"username": username, "password": "wrong-password"})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/login", strings.NewReader(string(body)))
	rec := httptest.NewRecorder()
	LoginHandler(database)(rec, req)
	return rec
}

// TestLoginHandler_OracleUnifiedResponse verifies the unauthenticated login
// endpoint returns the same generic body and status for a missing/inactive
// account, an active SAML-backed account, and a wrong local password — so it
// cannot be used to enumerate active SAML accounts.
func TestLoginHandler_OracleUnifiedResponse(t *testing.T) {
	database := newLoginOracleTestDB(t)
	setLoginOracleAppConfig(t)

	// An active SAML-backed user and an active local user.
	if _, err := database.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, is_active, source, role) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		"Sam", "User", "saml@example.com", "hash", 1, "saml", "user"); err != nil {
		t.Fatalf("seed saml user: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, is_active, source, role) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		"Lo", "Cal", "local@example.com", "$2a$10$wronghash", 1, "local", "user"); err != nil {
		t.Fatalf("seed local user: %v", err)
	}

	saml := loginOracleRequest(t, database, "saml@example.com")
	missing := loginOracleRequest(t, database, "nobody@example.com")
	badpass := loginOracleRequest(t, database, "local@example.com")

	// The status and body must be indistinguishable across the three cases.
	if saml.Code != http.StatusUnauthorized || missing.Code != http.StatusUnauthorized || badpass.Code != http.StatusUnauthorized {
		t.Fatalf("expected all 401, got saml=%d missing=%d badpass=%d", saml.Code, missing.Code, badpass.Code)
	}
	expected := "Incorrect username or password\n"
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"saml": saml, "missing": missing, "badpass": badpass,
	} {
		if rec.Body.String() != expected {
			t.Fatalf("expected body %q for %s, got %q", expected, name, rec.Body.String())
		}
	}
}

// TestLoginHandler_InactiveSAMLAccountUsesGenericResponse verifies an inactive
// SAML-backed account also falls into the generic branch (it is not selected by
// the active-only query), so it is indistinguishable from a missing account.
func TestLoginHandler_InactiveSAMLAccountUsesGenericResponse(t *testing.T) {
	database := newLoginOracleTestDB(t)
	setLoginOracleAppConfig(t)

	if _, err := database.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, is_active, source, role) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		"Sam", "Inactive", "inactive-saml@example.com", "hash", 0, "saml", "user"); err != nil {
		t.Fatalf("seed inactive saml user: %v", err)
	}

	rec := loginOracleRequest(t, database, "inactive-saml@example.com")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
	if rec.Body.String() != "Incorrect username or password\n" {
		t.Fatalf("expected generic body, got %q", rec.Body.String())
	}
}
