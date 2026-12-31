package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/testutil"
	"golang.org/x/crypto/bcrypt"
)

// The rules for the passwords, and the change of one's own password (#74).

func TestPasswords(t *testing.T) { checkPasswords(t, testutil.SetupReregServerDB) }

func TestMSSQL_Passwords(t *testing.T) { checkPasswords(t, testutil.SetupMSSQLReregServerDB) }

const (
	oldTestPassword = "pw" // shorter than the policy: it was set before the update
	newTestPassword = "another long one"
)

// passwordLab has a local account, two sessions of it, and a SAML account.
type passwordLab struct {
	t            *testing.T
	db           *sql.DB
	local, saml  int64
	mine, second string // console tokens of the local account
	samlSession  string
}

func newPasswordLab(t *testing.T, db *sql.DB) *passwordLab {
	t.Helper()
	config.Current.WebUI.SharedAccessSecret = "a-secret-for-the-tests-of-the-passwords"
	hash, err := bcrypt.GenerateFromPassword([]byte(oldTestPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	testutil.MustExec(t, db, `INSERT INTO users (first_name, last_name, email, password_hash, role, source) VALUES ('Jeanne', 'Martin', 'j.martin@pw.local', ?, 'admin', 'local')`, string(hash))
	testutil.MustExec(t, db, `INSERT INTO users (first_name, last_name, email, password_hash, role, source) VALUES ('Sam', 'L', 'sam@pw.local', '', 'user', 'saml')`)
	l := &passwordLab{t: t, db: db}
	l.local, l.saml = l.id("j.martin@pw.local"), l.id("sam@pw.local")
	l.mine, l.second, l.samlSession = l.open(l.local), l.open(l.local), l.open(l.saml)
	return l
}

func (l *passwordLab) id(email string) (id int64) {
	l.t.Helper()
	if err := l.db.QueryRow(`SELECT id FROM users WHERE email = ?`, email).Scan(&id); err != nil {
		l.t.Fatal(err)
	}
	return id
}

func (l *passwordLab) open(id int64) string {
	l.t.Helper()
	token, err := auth.OpenSession(l.db, store.SessionAccount{UserID: id}, auth.LoginProof{}, config.Current)
	if err != nil {
		l.t.Fatal(err)
	}
	return token.Signed
}

func (l *passwordLab) call(h http.HandlerFunc, method, session, id, body string) *httptest.ResponseRecorder {
	l.t.Helper()
	r := httptest.NewRequest(method, "/", strings.NewReader(body))
	r.SetPathValue("id", id)
	if session != "" {
		r.AddCookie(&http.Cookie{Name: "jwt_token", Value: session})
	}
	r = r.WithContext(context.WithValue(r.Context(), "userId", "j.martin@pw.local"))
	w := httptest.NewRecorder()
	h(w, r)
	return w
}

func (l *passwordLab) want(step string, w *httptest.ResponseRecorder, code int, words ...string) {
	l.t.Helper()
	if w.Code != code {
		l.t.Errorf("%s: %d %s, want %d", step, w.Code, w.Body, code)
	}
	for _, word := range words {
		if !strings.Contains(w.Body.String(), word) {
			l.t.Errorf("%s: %q does not contain %q", step, w.Body, word)
		}
	}
}

func (l *passwordLab) hasPassword(id int64, password string) bool {
	l.t.Helper()
	var hash string
	if err := l.db.QueryRow(`SELECT password_hash FROM users WHERE id = ?`, id).Scan(&hash); err != nil {
		l.t.Fatal(err)
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

func (l *passwordLab) isOpen(session string) bool {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(&http.Cookie{Name: "jwt_token", Value: session})
	_, reason := auth.ResolveSession(r, l.db, config.Current)
	return reason == ""
}

func change(current, next string) string {
	body, _ := json.Marshal(map[string]string{"current_password": current, "new_password": next})
	return string(body)
}

func checkPasswords(t *testing.T, setup func(*testing.T) *sql.DB) {
	t.Run("own password", func(t *testing.T) { checkOwnPassword(t, newPasswordLab(t, setup(t))) })
	t.Run("wrong current password", func(t *testing.T) { checkWrongCurrentPassword(t, newPasswordLab(t, setup(t))) })
	t.Run("set by an administrator", func(t *testing.T) { checkAdminSetsPasswords(t, newPasswordLab(t, setup(t))) })
	t.Run("settings", func(t *testing.T) { checkPasswordSettings(t, newPasswordLab(t, setup(t))) })
}

func checkOwnPassword(t *testing.T, l *passwordLab) {
	own := ChangeOwnPasswordHandler(l.db)
	l.want("without a session", l.call(own, "POST", "", "", change(oldTestPassword, newTestPassword)), 403)
	l.want("SAML account", l.call(own, "POST", l.samlSession, "", change("x", newTestPassword)), 409, "identity provider")
	l.want("no current password", l.call(own, "POST", l.mine, "", change("", newTestPassword)), 400)
	l.want("too short", l.call(own, "POST", l.mine, "", change(oldTestPassword, "short")), 400, "at least 12 characters")
	l.want("too long", l.call(own, "POST", l.mine, "", change(oldTestPassword, strings.Repeat("a", 73))), 400, "72 bytes")
	l.want("name in it", l.call(own, "POST", l.mine, "", change(oldTestPassword, "xx MARTIN xxxxx")), 400, "name")
	if !l.hasPassword(l.local, oldTestPassword) || !l.isOpen(l.second) {
		t.Fatal("a refused change had an effect")
	}
	l.want("accepted", l.call(own, "POST", l.mine, "", change(oldTestPassword, newTestPassword)), 204)
	if !l.hasPassword(l.local, newTestPassword) {
		t.Error("the password did not change")
	}
	if !l.isOpen(l.mine) || l.isOpen(l.second) || !l.isOpen(l.samlSession) {
		t.Errorf("open sessions: mine %v, my other one %v, another account %v", l.isOpen(l.mine), l.isOpen(l.second), l.isOpen(l.samlSession))
	}
	l.want("same password", l.call(own, "POST", l.mine, "", change(newTestPassword, newTestPassword)), 400, "different")
	if n := testutil.CountAuditAction(t, l.db, "update"); n != 1 {
		t.Errorf("%d changes in the audit, want 1", n)
	}

	// Another change was stored after the current password was checked.
	if err := store.ChangeOwnPassword(l.db, l.local, "an old hash", "x", ""); err != store.ErrAccountChanged {
		t.Errorf("concurrent change: %v", err)
	}
	if !l.hasPassword(l.local, newTestPassword) || !l.isOpen(l.mine) {
		t.Error("the refused concurrent change had an effect")
	}
}

func checkWrongCurrentPassword(t *testing.T, l *passwordLab) {
	own := ChangeOwnPasswordHandler(l.db)
	const wrong = "a-wrong-secret"
	for i := 0; i < auth.MaxLoginAttempts; i++ {
		w := l.call(own, "POST", l.mine, "", change(wrong, newTestPassword))
		l.want("wrong", w, 400, "current password is wrong")
	}
	l.want("blocked, even with the right one", l.call(own, "POST", l.mine, "", change(oldTestPassword, newTestPassword)), 429)
	if !l.hasPassword(l.local, oldTestPassword) {
		t.Error("the password changed")
	}
	if n := testutil.CountAuditAction(t, l.db, "password.refused"); n != auth.MaxLoginAttempts {
		t.Errorf("%d refusals in the audit", n)
	}
	var leaks int
	if err := l.db.QueryRow(`SELECT COUNT(*) FROM audit WHERE details LIKE ? OR details LIKE ?`, "%"+wrong+"%", "%"+newTestPassword+"%").Scan(&leaks); err != nil || leaks != 0 {
		t.Errorf("%d passwords in the audit (%v)", leaks, err)
	}
}

func checkAdminSetsPasswords(t *testing.T, l *passwordLab) {
	set := func(id int64, password string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"new_password": password})
		return l.call(ChangeUserPasswordHandler(l.db), "POST", l.mine, fmt.Sprint(id), string(body))
	}
	create := func(email, password string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"first_name": "Alice", "last_name": "Durand", "email": email, "password": password, "role": "user", "is_active": "1"})
		return l.call(CreateUserHandler(l.db), "POST", l.mine, "", string(body))
	}
	l.want("reset, too short", set(l.local, "short"), 400, "at least 12 characters")
	l.want("reset, 73 bytes", set(l.local, strings.Repeat("a", 73)), 400, "72 bytes")
	l.want("reset, SAML account", set(l.saml, newTestPassword), 409, "identity provider")
	l.want("reset, unknown account", set(999999, newTestPassword), 404)
	l.want("reset", set(l.local, newTestPassword), 204)
	l.want("create, too short", create("a@pw.local", "short"), 400, "at least 12 characters")
	l.want("create, 73 bytes", create("a@pw.local", strings.Repeat("a", 73)), 400, "72 bytes")
	l.want("create, name in it", create("a@pw.local", "alice-in-wonderland"), 400, "name")
	l.want("create", create("a@pw.local", newTestPassword), 200)
	if !l.hasPassword(l.id("a@pw.local"), newTestPassword) || !l.hasPassword(l.local, newTestPassword) {
		t.Error("a password was not stored")
	}
	if n := countRows(t, l.db, `SELECT COUNT(*) FROM users`); n != 3 {
		t.Errorf("%d accounts, want 3", n)
	}
}

func checkPasswordSettings(t *testing.T, l *passwordLab) {
	settings := AuthenticationSettingsHandler(l.db)
	const defaults = `{"password_min_length":12,"password_require_upper":false,"password_require_lower":false,"password_require_digit":false,"password_require_special":false,"password_refuse_personal":true}`
	l.want("defaults", l.call(settings, "GET", l.mine, "", ""), 200, defaults)
	l.want("too weak", l.call(settings, "PUT", l.mine, "", `{"password_min_length":7}`), 400, "between 8 and 30")
	l.want("too long", l.call(settings, "PUT", l.mine, "", `{"password_min_length":31}`), 400, "between 8 and 30")
	l.want("typing error", l.call(settings, "PUT", l.mine, "", `{"password_min_lenght":20}`), 400, "password_min_lenght")
	l.want("refused changes", l.call(settings, "GET", l.mine, "", ""), 200, defaults)

	// The fields left out keep their value, and each change has its entry in the audit.
	l.want("change", l.call(settings, "PUT", l.mine, "", `{"password_min_length":14,"password_require_digit":true}`), 200)
	l.want("read again", l.call(settings, "GET", l.mine, "", ""), 200, `"password_min_length":14`, `"password_require_digit":true`, `"password_refuse_personal":true`)
	if n := countRows(t, l.db, `SELECT COUNT(*) FROM audit WHERE target = 'authentication_settings' AND user_email = 'j.martin@pw.local'`); n != 2 {
		t.Errorf("%d entries in the audit, want 2", n)
	}
	var before, after string
	if err := l.db.QueryRow(`SELECT before_value, after_value FROM audit WHERE target = 'authentication_settings' AND details LIKE 'password_min_length%'`).Scan(&before, &after); err != nil || before != "12" || after != "14" {
		t.Errorf("audit: %q to %q (%v)", before, after, err)
	}

	// The new rules apply at once, not to the passwords that exist.
	l.want("new rules", l.call(ChangeOwnPasswordHandler(l.db), "POST", l.mine, "", change(oldTestPassword, "abcdefghijklm")), 400, "14 characters", "a digit")
	login := l.call(LoginHandler(l.db), "POST", "", "", `{"username":"j.martin@pw.local","password":"`+oldTestPassword+`"}`)
	l.want("sign-in with a password set before", login, 200)
	l.want("rules for the forms", l.call(MyUserInfoHandler(l.db), "GET", l.mine, "", ""), 200, "at least 14 characters", `"source":"local"`)

	// Without the policy, nothing is accepted.
	renamed := `ALTER TABLE authentication_settings RENAME COLUMN password_min_length TO gone`
	if config.Current.Database.Driver == "mssql" {
		renamed = `EXEC sp_rename 'authentication_settings.password_min_length', 'gone', 'COLUMN'`
	}
	testutil.MustExec(t, l.db, renamed)
	l.want("policy that cannot be read", l.call(ChangeOwnPasswordHandler(l.db), "POST", l.mine, "", change(oldTestPassword, newTestPassword+" 1")), 500)
}
