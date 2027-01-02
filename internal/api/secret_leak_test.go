package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
)

// Secret values used by the F25 secret-leak regression tests in the api package.
// They must never appear in captured log output or in persisted audit records:
// the code paths that handle them (login, SAML upload, API-token creation) must
// not log the password / key / token itself.
const (
	secretLoginPassword = "SECRET-login-password-SupeR-secret-xYz123-donot-log"
	secretSAMLPEMHeader = "-----BEGIN PRIVATE KEY-----"
	secretSAMLPEMBody   = "SECRET-saml-private-key-material-9f3c1a-donot-log"
)

// captureSlog installs a debug-level text slog handler and routes every rendered
// log line to the returned buffer via logs.SetTestWriter. It restores the
// previous logger, the slog default and the test writer on teardown, so the
// capture never leaks into later tests.
func captureSlog(t *testing.T) *bytes.Buffer {
	t.Helper()
	buf := &bytes.Buffer{}
	saved := logs.CurrentSlog()
	logs.SetupSlog("debug", "text")
	logs.SetTestWriter(buf)
	t.Cleanup(func() {
		logs.SetTestWriter(nil)
		logs.SetSlog(saved)
	})
	return buf
}

// TestSecretLeak_LoginPasswordNotLogged is the F25 regression guard for the
// login path: the submitted password is compared (bcrypt) but must never be
// written to any log stream. A wrong password is sent so the LoginHandler
// exercises the password branch and refuses (401); the test asserts the sentinel
// password appears neither in the captured slog/file output nor in the audit
// table's free-text details.
func TestSecretLeak_LoginPasswordNotLogged(t *testing.T) {
	database := newLoginOracleTestDB(t)
	setLoginOracleAppConfig(t)
	if _, err := database.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, is_active, source, role) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		"Local", "User", "local@example.com", "$2a$10$wronghash", 1, "local", "user"); err != nil {
		t.Fatalf("seed local user: %v", err)
	}

	buf := captureSlog(t)

	body, _ := json.Marshal(map[string]string{"username": "local@example.com", "password": secretLoginPassword})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/login", strings.NewReader(string(body)))
	rec := httptest.NewRecorder()
	LoginHandler(database)(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for a wrong password, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	out := buf.String()
	if strings.Contains(out, secretLoginPassword) {
		t.Fatalf("login password leaked into log output:\n%s", out)
	}

	// The audit record written on a failed login must not carry the password
	// either (details is a free-text field meant for an operator).
	var details string
	if err := database.QueryRow(`SELECT details FROM audit WHERE action = 'login.failed' ORDER BY id DESC LIMIT 1`).Scan(&details); err != nil {
		t.Fatalf("expected a login.failed audit row: %v", err)
	}
	if strings.Contains(details, secretLoginPassword) {
		t.Fatalf("login password leaked into the audit table: %q", details)
	}
}
