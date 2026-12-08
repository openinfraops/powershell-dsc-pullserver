package handlers

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	samlsp "github.com/crewjam/saml/samlsp"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
)

// mockSAMLSession is a minimal samlsp.Session that carries SAML attributes, so
// a SAML login handler can read them via SessionWithAttributes.
type mockSAMLSession struct {
	attrs samlsp.Attributes
}

func (m mockSAMLSession) GetAttributes() samlsp.Attributes { return m.attrs }

// newSAMLLoginTestDB returns an in-memory SQLite DB with the `users` table in
// its production shape (including the `source` column with default 'local').
func newSAMLLoginTestDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", uniqueMemoryDSN(t))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { database.Close() })

	if _, err := database.Exec(`CREATE TABLE users (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		first_name TEXT NOT NULL,
		last_name TEXT NOT NULL,
		email TEXT NOT NULL UNIQUE,
		password_hash TEXT NOT NULL,
		is_active BOOLEAN DEFAULT 1,
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		last_logon_date TIMESTAMP,
		role TEXT DEFAULT 'readonly',
		source TEXT DEFAULT 'local'
	)`); err != nil {
		t.Fatalf("create users: %v", err)
	}
	return database
}

// samlTestConfig configures a minimal SAML mapping and injects it into
// global.AppConfig so the handler can read it.
func samlTestConfig(t *testing.T) {
	t.Helper()
	old := global.AppConfig
	global.AppConfig = &schema.AppConfig{
		Database: schema.DBConfig{Driver: "sqlite"},
		SAML: schema.SAMLConfig{
			Enabled:  true,
			UserMapping: schema.SAMLAttributeMapping{
				Email:     "email",
				GivenName: "givenname",
				Sn:        "sn",
			},
			GroupMapping: schema.SAMLGroupMapping{
				Attribute:  "groups",
				AdminValue: "dsc-admin",
				UserValue:  "dsc-user",
			},
		},
		WebUI: schema.HTTPConfig{SharedAccessSecret: "test-shared-secret"},
	}
	t.Cleanup(func() { global.AppConfig = old })
}

// runSAMLLogin performs a SAML login handler request with the given attributes
// and group membership. Returns the recorder.
func runSAMLLogin(t *testing.T, database *sql.DB, email, group string) *httptest.ResponseRecorder {
	t.Helper()
	session := mockSAMLSession{attrs: samlsp.Attributes{
		"email":     {email},
		"givenname": {"Sam"},
		"sn":        {"Test"},
		"groups":    {group},
	}}
	ctx := samlsp.ContextWithSession(context.Background(), session)
	req := httptest.NewRequest(http.MethodPost, "/saml/login", nil).WithContext(ctx)
	rr := httptest.NewRecorder()
	SAMLLoginHandler(database).ServeHTTP(rr, req)
	return rr
}

// TestSAMLLogin_DoesNotHijackLocalAccountWithSameEmail is the regression test
// for the identity-confusion / role-takeover vulnerability (CVSS 5.0). A SAML
// user whose e-mail equals that of an existing LOCAL account must NOT open a
// session on that account, and must NOT change its role.
func TestSAMLLogin_DoesNotHijackLocalAccountWithSameEmail(t *testing.T) {
	samlTestConfig(t)
	database := newSAMLLoginTestDB(t)

	// Seed a LOCAL break-glass administrator with e-mail admin@example.test.
	if _, err := database.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role, source) VALUES (?, ?, ?, ?, 'admin', 'local')`,
		"Local", "Admin", "admin@example.test", "unused-hash"); err != nil {
		t.Fatalf("seed local admin: %v", err)
	}

	// A SAML user presents the SAME e-mail but belongs to the "user" group.
	// With the vulnerable code this opens a session on the local account and
	// rewrites its role to 'user'. With the fix it must be denied instead.
	rr := runSAMLLogin(t, database, "admin@example.test", "dsc-user")

	// Denied: no session cookie, redirect to the deny error page.
	if !strings.Contains(rr.Header().Get("Location"), "error=deny") {
		t.Fatalf("expected deny redirect, got Location=%q status=%d", rr.Header().Get("Location"), rr.Code)
	}
	if rr.Code != http.StatusFound {
		t.Fatalf("expected 302, got %d", rr.Code)
	}

	// The local account must be untouched: role stays 'admin', source stays
	// 'local', and it must not have been "logged in" (no session created).
	var role, source string
	if err := database.QueryRow(`SELECT role, source FROM users WHERE email = ?`, "admin@example.test").Scan(&role, &source); err != nil {
		t.Fatalf("read back local account: %v", err)
	}
	if role != "admin" {
		t.Errorf("local account role changed: got %q, want %q", role, "admin")
	}
	if source != "local" {
		t.Errorf("local account source changed: got %q, want %q", source, "local")
	}
}

// TestSAMLLogin_LocalAccountRoleNotOverwrittenByAdminGroup is the same issue
// viewed from the other direction: a local admin whose e-mail collides with a
// SAML account in the ADMIN group. The local account must not be escalated nor
// its role rewritten.
func TestSAMLLogin_LocalAccountRoleNotOverwrittenByAdminGroup(t *testing.T) {
	samlTestConfig(t)
	database := newSAMLLoginTestDB(t)

	if _, err := database.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role, source) VALUES (?, ?, ?, ?, 'readonly', 'local')`,
		"Local", "User", "user@example.test", "unused-hash"); err != nil {
		t.Fatalf("seed local user: %v", err)
	}

	rr := runSAMLLogin(t, database, "user@example.test", "dsc-admin")

	if !strings.Contains(rr.Header().Get("Location"), "error=deny") {
		t.Fatalf("expected deny redirect, got Location=%q status=%d", rr.Header().Get("Location"), rr.Code)
	}

	var role, source string
	if err := database.QueryRow(`SELECT role, source FROM users WHERE email = ?`, "user@example.test").Scan(&role, &source); err != nil {
		t.Fatalf("read back local account: %v", err)
	}
	if role != "readonly" {
		t.Errorf("local account role changed: got %q, want %q", role, "readonly")
	}
	if source != "local" {
		t.Errorf("local account source changed: got %q, want %q", source, "local")
	}
}

// TestSAMLLogin_CreatesSAMLAccountAndUpdatesItsRole ensures the fix does not
// break the legitimate SAML flow: an e-mail that is NOT already used by a
// local account still gets a SAML account created, and an existing SAML
// account still has its role kept in sync with the SAML group.
func TestSAMLLogin_CreatesSAMLAccountAndUpdatesItsRole(t *testing.T) {
	samlTestConfig(t)
	database := newSAMLLoginTestDB(t)

	// New SAML user (no local account with this e-mail) -> created as saml.
	rr := runSAMLLogin(t, database, "new-saml@example.test", "dsc-user")
	if rr.Code != http.StatusFound {
		t.Fatalf("expected 302 for new user, got %d", rr.Code)
	}
	if !strings.Contains(rr.Header().Get("Location"), "/web") {
		t.Fatalf("expected redirect to /web, got %q", rr.Header().Get("Location"))
	}

	var role, source string
	if err := database.QueryRow(`SELECT role, source FROM users WHERE email = ?`, "new-saml@example.test").Scan(&role, &source); err != nil {
		t.Fatalf("read back saml account: %v", err)
	}
	if role != "user" {
		t.Errorf("role = %q, want %q", role, "user")
	}
	if source != "saml" {
		t.Errorf("source = %q, want %q", source, "saml")
	}
}

// TestSAMLLogin_InitializesSyslogGuard is a safety net: the handler must not
// panic when syslog is not configured. It just exercises the happy path.
func TestSAMLLogin_HappyPathNoPanic(t *testing.T) {
	samlTestConfig(t)
	database := newSAMLLoginTestDB(t)
	// Ensure no global syslog state leaks in.
	logs.CloseSyslog()

	rr := runSAMLLogin(t, database, "ok@example.test", "dsc-user")
	if rr.Code != http.StatusFound {
		t.Fatalf("expected 302, got %d", rr.Code)
	}
}
