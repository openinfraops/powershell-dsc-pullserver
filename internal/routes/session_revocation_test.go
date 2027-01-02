package routes

import (
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
	"golang.org/x/crypto/bcrypt"
)

// sessionLab drives the production routes with real logins.
type sessionLab struct {
	t   *testing.T
	mux *http.ServeMux
	db  *sql.DB
	tk  *matrixTokens
}

func newSessionLab(t *testing.T) *sessionLab {
	t.Helper()
	mux, db, tk := setupMatrix(t)
	hash, err := bcrypt.GenerateFromPassword([]byte("pw"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	testutil.MustExec(t, db, `UPDATE users SET password_hash = ?`, string(hash))
	return &sessionLab{t, mux, db, tk}
}

func (l *sessionLab) login(email string) *http.Cookie {
	l.t.Helper()
	w := l.do(http.MethodPost, "/api/v1/login", `{"username":"`+email+`","password":"pw"}`, nil)
	for _, c := range w.Result().Cookies() {
		if c.Name == "jwt_token" && c.Value != "" {
			return c
		}
	}
	l.t.Fatalf("login %s: status %d, no session cookie", email, w.Code)
	return nil
}

func (l *sessionLab) do(method, path, body string, c *http.Cookie, headers ...string) *httptest.ResponseRecorder {
	l.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if c != nil {
		req.AddCookie(c)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	l.mux.ServeHTTP(w, req)
	return w
}

// wantSession checks a cookie on the API, on a web page and at renewal.
func (l *sessionLab) wantSession(what string, c *http.Cookie, open bool) {
	l.t.Helper()
	api := l.do(http.MethodGet, "/api/v1/my", "", c).Code
	renew := l.do(http.MethodPost, "/api/v1/session/refresh", "", c).Code
	page := l.do(http.MethodGet, "/web/profile", "", c).Code
	want := [3]int{http.StatusUnauthorized, http.StatusUnauthorized, http.StatusFound}
	if open {
		want = [3]int{http.StatusOK, http.StatusOK, http.StatusOK}
	}
	if got := [3]int{api, renew, page}; got != want {
		l.t.Fatalf("%s: api/renewal/page = %v, want %v", what, got, want)
	}
}

func (l *sessionLab) userID(email string) int64 { return userIDByEmail(l.t, l.db, email) }

func TestLogoutEndsOnlyThatSession(t *testing.T) {
	l := newSessionLab(t)
	first, second := l.login("user@matrix.local"), l.login("user@matrix.local")
	l.wantSession("before logout", first, true)
	if w := l.do(http.MethodPost, "/api/v1/logout", "", first); w.Code != http.StatusNoContent {
		t.Fatalf("logout: status %d", w.Code)
	}
	l.wantSession("copied cookie after logout", first, false)
	l.wantSession("other device", second, true)
}

// A token renewed before the logout names the same session: it must end too.
func TestLogoutEndsRenewedToken(t *testing.T) {
	l := newSessionLab(t)
	c := l.login("user@matrix.local")
	var renewed *http.Cookie
	for _, k := range l.do(http.MethodPost, "/api/v1/session/refresh", "", c).Result().Cookies() {
		if k.Name == "jwt_token" && k.Value != "" {
			renewed = k
		}
	}
	if renewed == nil {
		t.Fatal("renewal set no cookie")
	}
	l.wantSession("renewed token", renewed, true)
	l.do(http.MethodPost, "/api/v1/logout", "", c)
	l.wantSession("renewed token after logout", renewed, false)
}

func TestPasswordChangeEndsOtherSessions(t *testing.T) {
	l := newSessionLab(t)
	mine, stolen, user := l.login("admin@matrix.local"), l.login("admin@matrix.local"), l.login("user@matrix.local")
	change := func(path, body string) {
		t.Helper()
		if w := l.do(http.MethodPost, path, body, mine); w.Code != http.StatusNoContent {
			t.Fatalf("%s: status %d", path, w.Code)
		}
	}
	change("/api/v1/my/password", `{"current_password":"pw","new_password":"another-long-one"}`)
	l.wantSession("session making the change", mine, true)
	l.wantSession("other session of the account", stolen, false)
	l.wantSession("other account", user, true)
	change(fmt.Sprintf("/api/v1/users/%d/password", l.userID("user@matrix.local")), `{"new_password":"another-long-one"}`)
	l.wantSession("account changed by an admin", user, false)
	// API tokens are managed on their own.
	if w := l.do(http.MethodGet, "/api/v1/agents", "", nil, "Authorization", "Token "+l.tk.userAPIToken); w.Code != http.StatusOK {
		t.Fatalf("API token after a password change: status %d, want 200", w.Code)
	}
}

func TestDisabledAccountDoesNotRecoverItsSessions(t *testing.T) {
	l := newSessionLab(t)
	admin, user := l.login("admin@matrix.local"), l.login("user@matrix.local")
	path := fmt.Sprintf("/api/v1/users/%d/active?active=", l.userID("user@matrix.local"))
	l.do(http.MethodPost, path+"false", "", admin)
	l.wantSession("disabled account", user, false)
	l.do(http.MethodPost, path+"true", "", admin)
	l.wantSession("account enabled again", user, false)
	l.wantSession("new login", l.login("user@matrix.local"), true)
}

// The account has API tokens and a session: both reference it (#11).
func TestDeleteUserWithTokensAndSessions(t *testing.T) {
	l := newSessionLab(t)
	admin, user := l.login("admin@matrix.local"), l.login("user@matrix.local")
	path := fmt.Sprintf("/api/v1/users/%d", l.userID("user@matrix.local"))
	if w := l.do(http.MethodDelete, path, "", admin); w.Code != http.StatusNoContent {
		t.Fatalf("delete: status %d (%s)", w.Code, w.Body.String())
	}
	l.wantSession("deleted account", user, false)
	if w := l.do(http.MethodGet, "/api/v1/agents", "", nil, "Authorization", "Token "+l.tk.userAPIToken); w.Code != http.StatusUnauthorized {
		t.Fatalf("API token of a deleted account: status %d, want 401", w.Code)
	}
}

// The session follows the account, not the e-mail written in its token.
func TestSessionFollowsAccountNotEmail(t *testing.T) {
	l := newSessionLab(t)
	user := l.login("user@matrix.local")
	testutil.MustExec(t, l.db, `UPDATE users SET email = 'renamed@matrix.local' WHERE email = 'user@matrix.local'`)
	testutil.MustExec(t, l.db, `UPDATE users SET email = 'user@matrix.local' WHERE email = 'admin@matrix.local'`)
	if w := l.do(http.MethodGet, "/api/v1/my", "", user); !strings.Contains(w.Body.String(), "renamed@matrix.local") {
		t.Fatalf("session answers for another account: %s", w.Body.String())
	}
	if w := l.do(http.MethodGet, "/api/v1/users", "", user); w.Code != http.StatusForbidden {
		t.Fatalf("admin route with a user session: status %d, want 403", w.Code)
	}
}

func signTestToken(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()
	s, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(testJWTSecret))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// A signed token is not enough: it must name an open session and an expiry.
func TestTokenWithoutOpenSessionIsRefused(t *testing.T) {
	l := newSessionLab(t)
	exp := time.Now().Add(time.Hour).Unix()
	sid := testutil.OpenUserSession(t, l.db, "admin@matrix.local")
	for name, claims := range map[string]jwt.MapClaims{
		"issued before the upgrade": {"sub": "admin@matrix.local", "exp": exp},
		"unknown session":           {"sub": "admin@matrix.local", "exp": exp, "sid": "nope"},
		"no expiry":                 {"sub": "admin@matrix.local", "sid": sid},
	} {
		l.wantSession(name, &http.Cookie{Name: "jwt_token", Value: signTestToken(t, claims)}, false)
	}
}

// The credential that authenticates a request is also the one that gives its role.
func TestHeaderCannotLendItsRoleToACookie(t *testing.T) {
	l := newSessionLab(t)
	user := l.login("user@matrix.local")
	for _, h := range []string{"Bearer " + l.tk.adminJWT, "Token " + l.tk.adminAPIToken} {
		if w := l.do(http.MethodGet, "/api/v1/users", "", user, "Authorization", h); w.Code != http.StatusForbidden {
			t.Fatalf("user cookie with an admin header: status %d, want 403", w.Code)
		}
	}
}

// A database error refuses the request without calling the session expired.
func TestSessionDatabaseErrorIsUnavailable(t *testing.T) {
	l := newSessionLab(t)
	c := l.login("user@matrix.local")
	testutil.MustExec(t, l.db, `ALTER TABLE user_sessions RENAME TO user_sessions_away`)
	for _, p := range []string{"/api/v1/my", "/web/profile"} {
		if w := l.do(http.MethodGet, p, "", c); w.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s: status %d, want 503", p, w.Code)
		}
	}
}

// A session that must choose a new password only gets the page to do it, and the change
// opens the console again (#74).
func TestPasswordChangeRequiredLimitsTheConsole(t *testing.T) {
	l := newSessionLab(t)
	email := l.anAdmin()
	testutil.MustExec(t, l.db, `UPDATE users SET must_change_password = 1 WHERE email = ?`, email)
	cookie := l.login(email)
	check := func(step string, api, page int, location string) {
		t.Helper()
		if got := l.do(http.MethodGet, "/api/v1/users", "", cookie).Code; got != api {
			t.Errorf("%s: API %d, want %d", step, got, api)
		}
		for _, path := range []string{"/web", "/web/profile", "/web/saml_config"} {
			w := l.do(http.MethodGet, path, "", cookie)
			if w.Code != page || w.Header().Get("Location") != location {
				t.Errorf("%s: %s gives %d to %q, want %d to %q", step, path, w.Code, w.Header().Get("Location"), page, location)
			}
		}
		if got := l.do(http.MethodGet, "/web/password", "", cookie).Code; got != http.StatusOK {
			t.Errorf("%s: page of the password %d, want 200", step, got)
		}
	}
	check("before", http.StatusForbidden, http.StatusFound, "/web/password")
	w := l.do(http.MethodPost, "/api/v1/my/password", `{"current_password":"pw","new_password":"another-long-one"}`, cookie, "Origin", "http://example.com")
	if w.Code != http.StatusNoContent {
		t.Fatalf("change: %d %s", w.Code, w.Body)
	}
	check("after", http.StatusOK, http.StatusOK, "")
	if w := l.do(http.MethodGet, "/web/password", "", nil); w.Code != http.StatusFound {
		t.Errorf("page of the password without a session: %d, want 302", w.Code)
	}
}

func (l *sessionLab) anAdmin() (email string) {
	l.t.Helper()
	if err := l.db.QueryRow(`SELECT MIN(email) FROM users WHERE role = 'admin'`).Scan(&email); err != nil {
		l.t.Fatal(err)
	}
	return email
}
