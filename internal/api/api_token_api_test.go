package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// The API tokens with a lifetime: creation, refusal, audit and numbers (#75).

func TestAPITokens(t *testing.T) { checkAPITokens(t, testutil.SetupReregServerDB) }

func TestMSSQL_APITokens(t *testing.T) { checkAPITokens(t, testutil.SetupMSSQLReregServerDB) }

type tokenLab struct {
	t   *testing.T
	db  *sql.DB
	mux http.Handler
	id  int64
}

func checkAPITokens(t *testing.T, setup func(*testing.T) *sql.DB) {
	db := setup(t)
	config.Current.WebUI.MetricsToken = ""
	testutil.MustExec(t, db, `INSERT INTO users (first_name, last_name, email, password_hash, role, source, is_active) VALUES ('S', 'V', 'svc@token.local', 'x', 'admin', 'local', 1)`)
	l := &tokenLab{t: t, db: db}
	if err := db.QueryRow(`SELECT id FROM users WHERE email = 'svc@token.local'`).Scan(&l.id); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("GET /tokens", ListOpenAPITokensHandler(db))
	mux.Handle("GET /users/{id}/tokens", ListUserAPITokensHandler(db))
	mux.Handle("POST /users/{id}/tokens", CreateUserAPITokenHandler(db))
	mux.Handle("POST /users/{id}/tokens/{tokenid}/revoke", RevokeUserAPITokenHandler(db))
	mux.Handle("DELETE /users/{id}/tokens/{tokenid}", DeleteUserAPITokenHandler(db))
	mux.Handle("GET /admin", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, auth.IsAdmin(r, db)) }))
	l.mux = auth.JwtOrAPITokenAuthMiddleware(db)(mux)
	if err := store.StoreAPIToken(db, l.id, "first", "first", store.APITokenEnd(100)); err != nil {
		t.Fatal(err)
	}
	t.Run("creation", l.creation)
	t.Run("created by a token", l.createdByToken)
	t.Run("expired", l.expired)
	t.Run("last sign-in", l.lastSignIn)
	t.Run("audit", l.audit)
	t.Run("numbers", l.numbers)
}

func (l *tokenLab) call(token, method, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Authorization", "Token "+token)
	w := httptest.NewRecorder()
	l.mux.ServeHTTP(w, r)
	return w
}

func (l *tokenLab) path() string { return "/users/" + strconv.FormatInt(l.id, 10) + "/tokens" }

func (l *tokenLab) creation(t *testing.T) {
	testutil.MustExec(t, l.db, `UPDATE authentication_settings SET api_token_max_days = 90 WHERE id = 1`)
	for body, days := range map[string]int{
		`{"label":"default"}`:                       90,
		`{"label":"short","expires_in_days":1}`:     1,
		`{"label":"longest","expires_in_days":90}`:  90,
		`{"label":"above","expires_in_days":91}`:    0,
		`{"label":"zero","expires_in_days":0}`:      0,
		`{"label":"negative","expires_in_days":-1}`: 0,
	} {
		w := l.call("first", "POST", l.path(), body)
		if days == 0 {
			if w.Code != 400 || !strings.Contains(w.Body.String(), "between 1 and 90") {
				t.Errorf("%s: %d %s", body, w.Code, w.Body)
			}
			continue
		}
		var got struct {
			Token string    `json:"token"`
			End   time.Time `json:"expires_at"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); w.Code != 200 || err != nil {
			t.Fatalf("%s: %d %s", body, w.Code, w.Body)
		}
		if d := time.Until(got.End) - time.Duration(days)*24*time.Hour; d > time.Minute || d < -time.Minute {
			t.Errorf("%s ends on %s, want %d days", body, got.End, days)
		}
		if w := l.call(got.Token, "GET", "/admin", ""); w.Body.String() != "true" {
			t.Errorf("%s: the new token gives %d %s", body, w.Code, w.Body)
		}
	}
	// The dates of the list can be read by the browser.
	var list []struct {
		Label     string     `json:"label"`
		ExpiresAt time.Time  `json:"expires_at"`
		LastUsed  *time.Time `json:"last_used_at"`
	}
	w := l.call("first", "GET", l.path(), "")
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || len(list) != 4 {
		t.Fatalf("list: %v %s", err, w.Body)
	}
	for _, tok := range list {
		if tok.LastUsed == nil || time.Since(*tok.LastUsed) > time.Hour || time.Until(tok.ExpiresAt) < time.Hour {
			t.Errorf("token = %+v", tok)
		}
	}
}

// A token that creates another one outlives its own end: the administrators see it.
func (l *tokenLab) createdByToken(t *testing.T) {
	by := fmt.Sprintf(`with the API token #%d "first" of svc@token.local`, l.tokenID("first"))
	if n := countRows(t, l.db, `SELECT COUNT(*) FROM audit WHERE target = 'api_token' AND action = 'create' AND details LIKE ?`, "%"+by); n != 3 {
		t.Errorf("%d entries name the token that was used, want 3", n)
	}
	// One notification for a token that creates several ones, not one each time.
	if n := countRows(t, l.db, `SELECT COUNT(*) FROM security_notifications WHERE action = 'api_token.created_by_token' AND occurrence_count = 3 AND severity = 'medium' AND details LIKE ?`, "%"+strings.TrimPrefix(by, "with the ")+"%"); n != 1 {
		t.Errorf("%d notifications, want 1 for the 3 tokens", n)
	}
	// One for each token, even with the same label: a stolen one does not hide behind a script.
	for _, label := range []string{"renewed-1", "renewed-2"} {
		if err := store.StoreAPIToken(l.db, l.id, label, "renewed", store.APITokenEnd(1)); err != nil {
			t.Fatal(err)
		}
		if w := l.call(label, "POST", l.path(), `{"label":"next","expires_in_days":1}`); w.Code != 200 {
			t.Errorf("renewal: %d %s", w.Code, w.Body)
		}
	}
	if n := countRows(t, l.db, `SELECT COUNT(*) FROM security_notifications WHERE occurrence_count = 1 AND details LIKE '%"renewed"%'`); n != 2 {
		t.Errorf("%d notifications, want 1 for each of the 2 tokens", n)
	}
	testutil.MustExec(t, l.db, `DELETE FROM user_api_tokens WHERE label IN ('renewed', 'next')`)
	// The label goes to the audit and to the notifications.
	for length, code := range map[int]int{255: 200, 256: 400} {
		if w := l.call("first", "POST", l.path(), `{"label":"`+strings.Repeat("x", length)+`"}`); w.Code != code {
			t.Errorf("label of %d: %d %s, want %d", length, w.Code, w.Body, code)
		}
	}
	testutil.MustExec(t, l.db, `DELETE FROM user_api_tokens WHERE label LIKE 'xxx%'`)
	// One token too many is a refusal with its reason, not a failure of the server.
	for i := range 9 {
		if err := store.StoreAPIToken(l.db, l.id, fmt.Sprintf("full-%d", i), "full", store.APITokenEnd(1)); err != nil {
			break
		}
	}
	if w := l.call("first", "POST", l.path(), `{"label":"one too many"}`); w.Code != 409 || !strings.Contains(w.Body.String(), "max 10") {
		t.Errorf("one token too many: %d %s, want 409", w.Code, w.Body)
	}
	testutil.MustExec(t, l.db, `DELETE FROM user_api_tokens WHERE label = 'full'`)
	// From the console, nothing to announce.
	r := httptest.NewRequest("POST", "/", strings.NewReader(`{"label":"console"}`))
	r.SetPathValue("id", strconv.FormatInt(l.id, 10))
	r.Header.Set("Authorization", "Token first") // ignored: the session comes first
	r = r.WithContext(context.WithValue(r.Context(), "userId", "svc@token.local"))
	w := httptest.NewRecorder()
	CreateUserAPITokenHandler(l.db)(w, r)
	if n := countRows(t, l.db, `SELECT COUNT(*) FROM audit WHERE details LIKE '%"console"%' AND details LIKE '%with the API token%'`); w.Code != 200 || n != 0 {
		t.Errorf("console: %d, %d entries name a token", w.Code, n)
	}
	testutil.MustExec(t, l.db, `DELETE FROM user_api_tokens WHERE label = 'console'`)
}

func (l *tokenLab) expired(t *testing.T) {
	if err := store.StoreAPIToken(l.db, l.id, "late", "late", time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	before := auth.AuthRejectionCounts()
	if w := l.call("late", "GET", "/tokens", ""); w.Code != 401 || !strings.Contains(w.Body.String(), "Expired") {
		t.Errorf("middleware: %d %s", w.Code, w.Body)
	}
	after := auth.AuthRejectionCounts()
	if after[auth.AuthRejectExpiredAPIToken] != before[auth.AuthRejectExpiredAPIToken]+1 || after[auth.AuthRejectInvalidAPIToken] != before[auth.AuthRejectInvalidAPIToken] {
		t.Errorf("rejections: %v, then %v", before, after)
	}
	r := httptest.NewRequest("GET", "/metrics", nil)
	r.Header.Set("Authorization", "Token late")
	if auth.IsAdmin(r, l.db) {
		t.Error("IsAdmin accepts an expired token")
	}
	w := httptest.NewRecorder()
	MetricsHandler(l.db).ServeHTTP(w, r)
	if w.Code != 401 {
		t.Errorf("/metrics: %d", w.Code)
	}
}

// The last sign-in of the account is written once per hour, not at each request.
func (l *tokenLab) lastSignIn(t *testing.T) {
	for _, c := range []struct {
		ago     time.Duration
		written bool
	}{{50 * time.Minute, false}, {70 * time.Minute, true}} {
		before := time.Now().Add(-c.ago).UTC()
		testutil.MustExec(t, l.db, `UPDATE users SET last_logon_date = ? WHERE id = ?`, before, l.id)
		l.call("first", "GET", "/admin", "")
		recent := time.Now().Add(-10 * time.Minute).UTC()
		if got := countRows(t, l.db, `SELECT COUNT(*) FROM users WHERE id = ? AND last_logon_date > ?`, l.id, recent) == 1; got != c.written {
			t.Errorf("a request %s after the last one: written = %t, want %t", c.ago, got, c.written)
		}
	}
}

func (l *tokenLab) tokenID(label string) (id int64) {
	l.t.Helper()
	if err := l.db.QueryRow(`SELECT id FROM user_api_tokens WHERE label = ?`, label).Scan(&id); err != nil {
		l.t.Fatal(err)
	}
	return id
}

func (l *tokenLab) audit(t *testing.T) {
	id := l.tokenID("short")
	one := fmt.Sprintf("%s/%d", l.path(), id)
	for range 2 { // the second revocation changes nothing, and is not audited
		if w := l.call("first", "POST", one+"/revoke", ""); w.Code != 204 {
			t.Errorf("revoke: %d %s", w.Code, w.Body)
		}
	}
	if w := l.call("first", "DELETE", one, ""); w.Code != 204 {
		t.Errorf("delete: %d %s", w.Code, w.Body)
	}
	rows, err := l.db.Query(`SELECT action, details, user_email, ip_address FROM audit WHERE target = 'api_token' AND details LIKE '%"short"%' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var action, details, actor, address string
		if err := rows.Scan(&action, &details, &actor, &address); err != nil {
			t.Fatal(err)
		}
		if actor != "svc@token.local" || address != "192.0.2.1" || !strings.Contains(details, "of svc@token.local") {
			t.Errorf("entry = %s %s %s %s", action, details, actor, address)
		}
		got = append(got, action)
	}
	if strings.Join(got, ",") != "create,revoke,delete" {
		t.Errorf("audit = %v", got)
	}
}

// The numbers of /metrics name nobody.
func (l *tokenLab) numbers(t *testing.T) {
	config.Current.WebUI.MetricsToken = "for-metrics"
	t.Cleanup(func() { config.Current.WebUI.MetricsToken = "" })
	r := httptest.NewRequest("GET", "/metrics", nil)
	r.Header.Set("Authorization", "Bearer for-metrics")
	w := httptest.NewRecorder()
	MetricsHandler(l.db).ServeHTTP(w, r)
	// first, default and longest are active. late is expired, and was used.
	for _, want := range []string{"dsc_api_tokens_active 3\n", "dsc_api_tokens_expiring_soon 0\n", "dsc_api_tokens_expiring_urgent 0\n", "dsc_api_tokens_expired_in_use 1\n", "dsc_api_tokens_next_expiry_days 89\n", `reason="expired_api_token"`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(w.Body.String(), "svc@token") || strings.Contains(w.Body.String(), "longest") {
		t.Error("/metrics names a token or its owner")
	}
	w = l.call("first", "GET", "/tokens", "")
	if b := w.Body.String(); w.Code != 200 || !strings.Contains(b, `"owner":"svc@token.local"`) || strings.Index(b, `"late"`) > strings.Index(b, `"first"`) {
		t.Errorf("list: %d %s", w.Code, b)
	}
}

// The template reads /metrics with the token that does not expire, and warns before the end of
// the other tokens.
func TestZabbixTemplate_APITokens(t *testing.T) {
	data, err := os.ReadFile("../../contrib/zabbix/zabbix_template.yml")
	if err != nil {
		t.Fatal(err)
	}
	_, item, _ := strings.Cut(string(data), "key: dsc.metrics\n")
	item, _, _ = strings.Cut(item, "- uuid:")
	if !strings.Contains(item, "'Bearer {$METRICS_TOKEN}'") {
		t.Errorf("dsc.metrics does not use web_ui.metrics_token:\n%s", item)
	}
	db := setupMonitoringDB(t)
	setMetricsToken(t, "x")
	r := httptest.NewRequest("GET", "/metrics", nil)
	r.Header.Set("Authorization", "Bearer x")
	w := httptest.NewRecorder()
	MetricsHandler(db).ServeHTTP(w, r)
	for _, name := range []string{"active", "expiring_soon", "expiring_urgent", "expired_in_use", "next_expiry_days"} {
		if !strings.Contains(string(data), "'dsc_api_tokens_"+name+"'") || !strings.Contains(w.Body.String(), "\ndsc_api_tokens_"+name+" 0\n") {
			t.Errorf("dsc_api_tokens_%s is not in the template, or not on a server without a token", name)
		}
	}
	for _, want := range []string{"dsc.metrics.api_tokens_expiring_soon)>last(", "dsc.metrics.api_tokens_expiring_urgent)>0", "nodata(/Template - DSC Console/dsc.console.scheduler.task_count,"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("no trigger with %q", want)
		}
	}
}

// A database that gives no answer is not a bad token: nobody must renew a good one for this.
func TestAPITokenWithoutDatabase(t *testing.T) {
	db := testutil.SetupReregServerDB(t)
	h := auth.JwtOrAPITokenAuthMiddleware(db)(http.NotFoundHandler())
	call := func() int {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Authorization", "Token unknown")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if code := call(); code != 401 {
		t.Errorf("unknown token: %d, want 401", code)
	}
	db.Close()
	if code := call(); code != 503 {
		t.Errorf("no database: %d, want 503", code)
	}
}
