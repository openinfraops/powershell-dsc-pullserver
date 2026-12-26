package web

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/testutil"
)

// An account already bound to its SAML identity signs in with an e-mail that
// belongs to another account: no session may be opened, on either account.
func TestSAMLLogin_BoundAccountCannotTakeAnotherEmail(t *testing.T) {
	samlTestConfig(t)
	database := newSAMLLoginTestDB(t)
	testutil.MustExec(t, database, `INSERT INTO users (first_name, last_name, email, password_hash, role, source)
		VALUES ('Local', 'Admin', 'admin@example.test', 'x', 'admin', 'local')`)
	if rr := runSAMLLoginNameID(t, database, "bob@example.test", "subject-bob", "dsc-user"); rr.Header().Get("Location") != "/web" {
		t.Fatalf("first login: %d %s", rr.Code, rr.Header().Get("Location"))
	}
	rr := runSAMLLoginNameID(t, database, "admin@example.test", "subject-bob", "dsc-user")
	if loc := rr.Header().Get("Location"); loc != "/web/login?error=deny" {
		t.Fatalf("login with another account's e-mail: %d %s, want a denial", rr.Code, loc)
	}
	for _, c := range rr.Result().Cookies() {
		if c.Name == "jwt_token" && c.Value != "" {
			t.Fatal("a session was issued")
		}
	}
	if n := testutil.CountAuditAction(t, database, "login.failed"); n != 1 {
		t.Fatalf("login.failed audit rows = %d, want 1", n)
	}
}

// The session is recorded on the account resolved from the SAML identity.
func TestSAMLLogin_SessionBelongsToBoundAccount(t *testing.T) {
	samlTestConfig(t)
	database := newSAMLLoginTestDB(t)
	rr := runSAMLLoginNameID(t, database, "bob@example.test", "subject-bob", "dsc-user")
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, c := range rr.Result().Cookies() {
		if c.Name == "jwt_token" && c.Value != "" {
			req.AddCookie(c)
		}
	}
	// The SAML middleware is not live in this test: the session is refused for that
	// reason only, once its signature and expiry are accepted.
	if _, reason := auth.ResolveSession(req, database, config.Current); reason != auth.AuthRejectSamlRevoked {
		t.Fatalf("reason = %q, want %q", reason, auth.AuthRejectSamlRevoked)
	}
	var email string
	if err := database.QueryRow(`SELECT u.email FROM user_sessions s JOIN users u ON u.id = s.user_id`).Scan(&email); err != nil || email != "bob@example.test" {
		t.Fatalf("session owner = %q (%v)", email, err)
	}
}
