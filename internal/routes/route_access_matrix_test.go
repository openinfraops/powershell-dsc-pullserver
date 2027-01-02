package routes

import (
	"database/sql"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/assets"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/staticassets"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/service"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/web"
	_ "modernc.org/sqlite"
)

// This file implements T6.1: an access matrix that locks the route table.
//
// Two tests:
//   - TestRouteAccessMatrixIsComplete cross-checks that every route registered
//     in internal/routes/web_routes.go (and dsc_routes.go, excluding the DSC
//     protocol .svc routes) has exactly one row in testdata/route_access.csv.
//     This is what stops a new route from being added without documenting who
//     may call it (the same "no undocumented route" idea as the CI job, but
//     against the access matrix).
//   - TestRouteAccessMatrix builds the REAL production mux (the same registration
//     function the server uses), then probes each CSV row without credentials,
//     with a non-admin token and with an admin token, asserting the
//     authorization outcome for the route's class.

// routeClass is the authorization class of a route in the matrix.
type routeClass string

const (
	classPublic         routeClass = "public"           // no auth required
	classPublicRedirect routeClass = "public-redirect"  // no auth, always returns an HTTP redirect
	classToken          routeClass = "token"            // authenticated (JWT or API token), both roles allowed
	classAuthFiltered   routeClass = "auth-filtered"    // authenticated, handler filters data by role, user+admin allowed
	classSelfOrAdmin    routeClass = "self-or-admin"    // authenticated; a non-admin may only act on its own resource
	classAdmin          routeClass = "admin"            // admin only (middleware wrapper)
	classAdminInHandler routeClass = "admin-in-handler" // admin only (enforced inside the handler)
	classSAMLSlot       routeClass = "saml-session"     // SAML-session authenticated (JWT/API tokens out of scope)
	classCookieSession  routeClass = "cookie-session"   // browser JWT-cookie authenticated; refuses Authorization header
)

// matrixRows is a single row of testdata/route_access.csv.
type matrixRow struct {
	method    string // HTTP method, or "ANY" when the route matches every method
	path      string // route path pattern, as registered (e.g. /api/v1/groups/{id})
	class     routeClass
	selfParam string // for classSelfOrAdmin: the path param naming "self" (e.g. id, tokenid)
}

// ---------------------------------------------------------------------------

// loadMatrixRows reads testdata/route_access.csv.
func loadMatrixRows(t *testing.T) []matrixRow {
	t.Helper()
	data, err := os.ReadFile("testdata/route_access.csv")
	if err != nil {
		t.Fatalf("read testdata/route_access.csv: %v", err)
	}
	var rows []matrixRow
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ",")
		if len(parts) < 3 {
			t.Fatalf("testdata/route_access.csv line %d: expected METHOD,path,class[,selfParam], got %q", i+1, line)
		}
		row := matrixRow{
			method: strings.TrimSpace(parts[0]),
			path:   strings.TrimSpace(parts[1]),
			class:  routeClass(strings.TrimSpace(parts[2])),
		}
		if len(parts) >= 4 {
			row.selfParam = strings.TrimSpace(parts[3])
		}
		switch row.class {
		case classPublic, classPublicRedirect, classToken, classAuthFiltered, classSelfOrAdmin, classAdmin, classAdminInHandler, classSAMLSlot, classCookieSession:
		default:
			t.Fatalf("testdata/route_access.csv line %d: unknown class %q", i+1, row.class)
		}
		if row.class == classSelfOrAdmin && row.selfParam == "" {
			t.Fatalf("testdata/route_access.csv line %d: self-or-admin row needs a 4th column naming the self param", i+1)
		}
		rows = append(rows, row)
	}
	return rows
}

// ---------------------------------------------------------------------------

// matrixTokens holds the credentials used to probe the matrix.
type matrixTokens struct {
	// API tokens (Authorization: Token <t>) — used for /api/* routes.
	adminAPIToken string
	userAPIToken  string
	otherAPIToken string
	// JWTs (Authorization: Bearer <jwt>) — used for the web routes, which only
	// accept a JWT (or cookie), never the Token API-token header.
	adminJWT string
	userJWT  string
	// User ids, for the self-or-admin "id" routes (own vs other).
	userID  int64
	otherID int64
}

const testJWTSecret = "matrix-test-shared-secret-0123456789abcdef"

// setupMatrixDB opens a temp-file SQLite database with the full production
// schema applied via the migration runner. A file-backed DB is used (instead of
// the shared in-memory cache) because the access matrix opens and closes many
// connections while probing hundreds of routes: under cache=shared the
// in-memory DB is dropped whenever the last connection closes, which would wipe
// the seeded users/tokens mid-test. A file on disk persists regardless.
func setupMatrixDB(t *testing.T) *sql.DB {
	t.Helper()
	// Opened as the server does: the tasks started by the matrix write in the background,
	// so the other requests must wait for the lock instead of failing.
	db, err := store.OpenDB(&config.DBConfig{Driver: "sqlite", Database: filepath.Join(t.TempDir(), "matrix.db")})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := store.Migrate(db, "sqlite"); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return db
}

// setupMatrix builds the production mux against a migrated temp-file DB and
// seeds an admin, a non-admin and a second non-admin user with API tokens and
// JWTs. It returns the mux, the db and the credentials.
func setupMatrix(t *testing.T) (*http.ServeMux, *sql.DB, *matrixTokens) {
	t.Helper()
	db := setupMatrixDB(t)
	store.SetShared(db)
	oldCfg := config.Current
	config.Current = &config.AppConfig{
		Database:      config.DBConfig{Driver: "sqlite"},
		DSCPullServer: config.HTTPConfig{SharedAccessSecret: testJWTSecret},
		WebUI:         config.HTTPConfig{SharedAccessSecret: testJWTSecret},
	}
	t.Cleanup(func() { config.Current = oldCfg })
	t.Cleanup(func() { waitForTasks(t, db) }) // before the database closes
	testutil.CreateAuthTables(t, db)

	webFS, err := fs.Sub(assets.FS, "web")
	if err != nil {
		t.Fatalf("fs.Sub web: %v", err)
	}
	templatesFS, err := fs.Sub(assets.FS, "templates")
	if err != nil {
		t.Fatalf("fs.Sub templates: %v", err)
	}
	web.SetTemplateFS(templatesFS)
	if err := staticassets.Init(webFS); err != nil {
		t.Fatalf("staticassets.Init: %v", err)
	}

	mux := http.NewServeMux()
	RegisterWebRoutes(mux, db, auth.JwtOrAPITokenAuthMiddleware(db), nil, webFS)

	tk := &matrixTokens{}
	tk.adminAPIToken = seedMatrixUser(t, db, "admin@matrix.local", "admin")
	tk.userAPIToken = seedMatrixUser(t, db, "user@matrix.local", "user")
	tk.otherAPIToken = seedMatrixUser(t, db, "other@matrix.local", "user")

	tk.adminJWT = issueJWT(t, db, "admin@matrix.local")
	tk.userJWT = issueJWT(t, db, "user@matrix.local")

	tk.userID = userIDByEmail(t, db, "user@matrix.local")
	tk.otherID = userIDByEmail(t, db, "other@matrix.local")

	for _, p := range []struct {
		name string
		tok  string
	}{
		{"admin", tk.adminAPIToken},
		{"user", tk.userAPIToken},
		{"other", tk.otherAPIToken},
	} {
		if uid, err := store.CheckAPIToken(db, p.tok); err != nil || uid <= 0 {
			t.Fatalf("matrix setup: token %q is not valid: uid=%d err=%v", p.name, uid, err)
		}
	}

	return mux, db, tk
}

// waitForTasks waits for the end of the tasks started by the "run" routes.
func waitForTasks(t *testing.T, db *sql.DB) {
	t.Helper()
	tasks, err := store.ListSchedulerTasks(db)
	if err != nil {
		t.Errorf("list the tasks: %v", err)
		return
	}
	deadline := time.Now().Add(time.Minute)
	for _, task := range tasks {
		for service.TaskRunning(task.TaskName) {
			if time.Now().After(deadline) {
				t.Errorf("task %q is still running", task.TaskName)
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}

// seedMatrixUser inserts a user with the given role and associates a fresh API
// token, returning the plaintext token.
func seedMatrixUser(t *testing.T, db *sql.DB, email, role string) string {
	t.Helper()
	res, err := db.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role) VALUES (?, ?, ?, ?, ?)`,
		"Matrix", "User", email, "x", role)
	if err != nil {
		t.Fatalf("insert user %s: %v", email, err)
	}
	uid, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("last insert id: %v", err)
	}
	tok, err := store.GenerateAPIToken()
	if err != nil {
		t.Fatalf("GenerateAPIToken: %v", err)
	}
	if err := store.StoreAPIToken(db, uid, tok, "matrix-test", store.APITokenEnd(365)); err != nil {
		t.Fatalf("StoreAPIToken: %v", err)
	}
	return tok
}

func userIDByEmail(t *testing.T, db *sql.DB, email string) int64 {
	t.Helper()
	var id int64
	if err := db.QueryRow(`SELECT id FROM users WHERE email = ?`, email).Scan(&id); err != nil {
		t.Fatalf("query user id for %s: %v", email, err)
	}
	return id
}

func latestTokenID(t *testing.T, db *sql.DB, userID int64) int64 {
	t.Helper()
	var id int64
	if err := db.QueryRow(`SELECT id FROM user_api_tokens WHERE user_id = ? ORDER BY id DESC LIMIT 1`, userID).Scan(&id); err != nil {
		t.Fatalf("query token id for user %d: %v", userID, err)
	}
	return id
}

// seedExtraToken stores a fresh API token for a user and returns the new token's
// row id. It is used for the self-or-admin "tokenid" probes, which may delete or
// revoke the targeted token: targeting a dedicated token keeps the user's main
// credential valid for the rest of the matrix.
func seedExtraToken(t *testing.T, db *sql.DB, userID int64) int64 {
	t.Helper()
	tok, err := store.GenerateAPIToken()
	if err != nil {
		t.Fatalf("GenerateAPIToken: %v", err)
	}
	if err := store.StoreAPIToken(db, userID, tok, "matrix-disposable", store.APITokenEnd(365)); err != nil {
		t.Fatalf("StoreAPIToken: %v", err)
	}
	return latestTokenID(t, db, userID)
}

func issueJWT(t *testing.T, db *sql.DB, email string) string {
	t.Helper()
	claims := jwt.MapClaims{
		"sub": email,
		"sid": testutil.OpenUserSession(t, db, email),
		"iat": time.Now().Unix(),
		"exp": time.Now().Add(time.Hour).Unix(),
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	s, err := tok.SignedString([]byte(testJWTSecret))
	if err != nil {
		panic(err)
	}
	return s
}

// ---------------------------------------------------------------------------

// schemeFor returns which auth header to use for a path:
//   - API routes use the "Token <t>" API-token header.
//   - /metrics only accepts a metrics_token or a user API token (not a JWT), so
//     it too is probed with the API token.
//   - /api/v1/my needs a JWT session (MyUserInfoHandler reads userId as a string,
//     which the API-token path stores as an integer), so it is probed with a JWT.
//     /api/v1/my/password refuses an API token too.
//   - everything else (web pages, SAML) uses a Bearer JWT, since the web
//     middleware only accepts a JWT (or cookie), not an API token.
func schemeFor(path string) string {
	if path == "/api/v1/my" || path == "/api/v1/my/password" {
		return "jwt"
	}
	if strings.HasPrefix(path, "/api/") || path == "/metrics" {
		return "api"
	}
	return "jwt"
}

// doRequest probes one route for the given role ("none", "user" or "admin"),
// using whichever credential the route's scheme accepts: API routes use the
// "Token <t>" API-token header; everything else (web pages, SAML) uses a Bearer
// JWT, since the web middleware only accepts a JWT (or cookie), not an API token.
func doRequest(mux *http.ServeMux, row matrixRow, tk *matrixTokens, role string) *httptest.ResponseRecorder {
	method := row.method
	if method == "ANY" {
		method = http.MethodGet
	}
	// admin-in-handler handlers often parse a path id into an integer BEFORE the
	// IsAdmin gate (e.g. UpdateConfigurationModelHandler returns 400 on a
	// non-numeric id). Replace "{id}" with a concrete numeric value so a non-admin
	// caller reaches the gate and gets the clean 403 the test asserts — which is
	// what lets the test catch a removed IsAdmin check.
	probePath := row.path
	if row.class == classAdminInHandler {
		probePath = strings.ReplaceAll(probePath, "{id}", "1")
	}
	req := httptest.NewRequest(method, probePath, nil)
	isAPI := schemeFor(row.path) == "api"
	// admin-in-handler mutation handlers decode the body BEFORE the admin check,
	// so an empty body short-circuits to 400 and never reaches the IsAdmin gate.
	// Send a valid (but minimal) JSON object so a non-admin reaches the gate and
	// gets a clean 403 — which is what lets the test catch a removed IsAdmin.
	if row.class == classAdminInHandler && (method == http.MethodPost || method == http.MethodPut) {
		req.Header.Set("Content-Type", "application/json")
		req.Body = io.NopCloser(strings.NewReader("{}"))
		req.ContentLength = 2
	}
	var cred string
	switch role {
	case "user":
		if isAPI {
			cred = tk.userAPIToken
		} else {
			cred = tk.userJWT
		}
	case "admin":
		if isAPI {
			cred = tk.adminAPIToken
		} else {
			cred = tk.adminJWT
		}
	}
	if cred != "" {
		if isAPI {
			req.Header.Set("Authorization", "Token "+cred)
		} else {
			req.Header.Set("Authorization", "Bearer "+cred)
		}
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	return w
}

// isLoginRedirect reports whether the response is a redirect that lands on the
// login page (the web routes redirect there when the session is missing/invalid).
func isLoginRedirect(w *httptest.ResponseRecorder) bool {
	switch w.Code {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return strings.HasPrefix(strings.ToLower(w.Header().Get("Location")), "/web/login")
	}
	return false
}

// isRejected reports whether the request was refused at the authentication /
// authorization layer: an HTTP 401, an HTTP 403, or a redirect to the login
// page (for the web routes).
func isRejected(w *httptest.ResponseRecorder) bool {
	return w.Code == http.StatusUnauthorized || w.Code == http.StatusForbidden || isLoginRedirect(w)
}

// expectAllowed asserts the response reached the handler (was not refused).
func expectAllowed(t *testing.T, name string, w *httptest.ResponseRecorder) {
	t.Helper()
	if isRejected(w) {
		t.Fatalf("%s: expected the request to be allowed, got status %d (Location=%q, body=%s)",
			name, w.Code, w.Header().Get("Location"), w.Body.String())
	}
}

// expectRejected asserts the response was refused at the auth layer.
func expectRejected(t *testing.T, name string, w *httptest.ResponseRecorder) {
	t.Helper()
	if !isRejected(w) {
		t.Fatalf("%s: expected the request to be refused (401/403/login redirect), got status %d (Location=%q)",
			name, w.Code, w.Header().Get("Location"))
	}
}

// expectForbidden asserts an explicit 403.
func expectForbidden(t *testing.T, name string, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusForbidden {
		t.Fatalf("%s: expected 403, got %d (body=%s)", name, w.Code, w.Body.String())
	}
}

// expandSelfPath builds a concrete path for the calling non-admin user acting on
// its own resource: every "{id}" becomes the user's own id and every "{tokenid}"
// becomes a freshly-seeded token that belongs to that user.
func expandSelfPath(t *testing.T, db *sql.DB, path string, tk *matrixTokens) string {
	t.Helper()
	return expandFor(t, db, path, tk.userID)
}

// expandOtherPath builds a concrete path for the calling non-admin user acting on
// another user's resource: every "{id}" becomes the other user's id and every
// "{tokenid}" becomes a freshly-seeded token that belongs to the other user.
func expandOtherPath(t *testing.T, db *sql.DB, path string, tk *matrixTokens) string {
	t.Helper()
	return expandFor(t, db, path, tk.otherID)
}

func expandFor(t *testing.T, db *sql.DB, path string, ownerID int64) string {
	t.Helper()
	path = strings.ReplaceAll(path, "{id}", strconv.FormatInt(ownerID, 10))
	if strings.Contains(path, "{tokenid}") {
		// Seed a fresh token per probe: the delete/revoke handlers mutate the
		// targeted token row, so the self and other probes must not share one.
		path = strings.ReplaceAll(path, "{tokenid}", strconv.FormatInt(seedExtraToken(t, db, ownerID), 10))
	}
	return path
}

// ---------------------------------------------------------------------------

func TestRouteAccessMatrix(t *testing.T) {
	mux, db, tk := setupMatrix(t)
	rows := loadMatrixRows(t)

	for _, row := range rows {
		row := row
		name := row.method + " " + row.path
		t.Run(strings.ReplaceAll(name, "/", "_"), func(t *testing.T) {
			switch row.class {
			case classPublic:
				expectAllowed(t, name+" (noauth)", doRequest(mux, row, tk, "none"))
				expectAllowed(t, name+" (user)", doRequest(mux, row, tk, "user"))
				expectAllowed(t, name+" (admin)", doRequest(mux, row, tk, "admin"))
			case classPublicRedirect:
				w := doRequest(mux, row, tk, "none")
				if w.Code < 300 || w.Code >= 400 {
					t.Fatalf("%s: expected a 3xx redirect, got %d", name, w.Code)
				}
			case classToken, classAuthFiltered:
				expectRejected(t, name+" (noauth)", doRequest(mux, row, tk, "none"))
				expectAllowed(t, name+" (user)", doRequest(mux, row, tk, "user"))
				expectAllowed(t, name+" (admin)", doRequest(mux, row, tk, "admin"))
			case classAdmin, classAdminInHandler:
				expectRejected(t, name+" (noauth)", doRequest(mux, row, tk, "none"))
				expectForbidden(t, name+" (user)", doRequest(mux, row, tk, "user"))
				expectAllowed(t, name+" (admin)", doRequest(mux, row, tk, "admin"))
			case classSelfOrAdmin:
				expectRejected(t, name+" (noauth)", doRequest(mux, row, tk, "none"))
				// own resource -> allowed
				self := matrixRow{method: row.method, path: expandSelfPath(t, db, row.path, tk), class: row.class}
				expectAllowed(t, name+" (user self)", doRequest(mux, self, tk, "user"))
				// another user's resource -> 403
				other := matrixRow{method: row.method, path: expandOtherPath(t, db, row.path, tk), class: row.class}
				expectForbidden(t, name+" (user other)", doRequest(mux, other, tk, "user"))
				// admin -> allowed on any resource
				expectAllowed(t, name+" (admin)", doRequest(mux, row, tk, "admin"))
			case classSAMLSlot:
				// Authenticated by a SAML session, so the no-auth caller must be
				// refused. The JWT/API-token credentials used by this matrix are
				// out of scope for the handler (it returns 401 without a SAML
				// session), so we assert only the no-auth rejection here.
				expectRejected(t, name+" (noauth)", doRequest(mux, row, tk, "none"))
			case classCookieSession:
				// Authenticated by the browser JWT cookie only; this endpoint
				// deliberately refuses an Authorization header (API clients keep
				// their own token), so the JWT/API-token probes used elsewhere are
				// out of scope. Assert only that an unauthenticated caller is
				// refused; the cookie-authenticated path is covered by the refresh
				// handler's own Go tests (TestSessionRefresh*).
				expectRejected(t, name+" (noauth)", doRequest(mux, row, tk, "none"))
			}
		})
	}
}

// ---------------------------------------------------------------------------

// registeredRouteRe extracts the route pattern from a mux.Handle / mux.HandleFunc
// registration in the route source files.
var registeredRouteRe = regexp.MustCompile(`mux\.Handle(?:Func)?\("([^"]+)"`)

var httpMethods = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "DELETE": true,
	"PATCH": true, "HEAD": true, "OPTIONS": true,
}

// setUpstreamRoutes reads the route registrations from web_routes.go and
// dsc_routes.go, returning the set of "METHOD path" routes. DSC protocol
// (.svc) routes are excluded: they authenticate with the node certificate /
// registration key and are covered by T6.2, not the access matrix.
func setUpstreamRoutes() map[string]bool {
	routes := map[string]bool{}
	for _, file := range []string{"web_routes.go", "dsc_routes.go"} {
		data, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		for _, m := range registeredRouteRe.FindAllSubmatch(data, -1) {
			pattern := string(m[1])
			if strings.Contains(pattern, "PSDSCPullServer.svc") {
				continue // DSC protocol route, excluded from the matrix
			}
			method, path := splitMethodPath(pattern)
			routes[method+" "+path] = true
		}
	}
	return routes
}

func splitMethodPath(pattern string) (method, path string) {
	if i := strings.IndexByte(pattern, ' '); i > 0 {
		head := pattern[:i]
		if httpMethods[head] {
			return head, pattern[i+1:]
		}
	}
	return "ANY", pattern
}

func TestRouteAccessMatrixIsComplete(t *testing.T) {
	rows := loadMatrixRows(t)

	// Index the CSV by "METHOD path".
	csv := map[string]bool{}
	for _, r := range rows {
		csv[r.method+" "+r.path] = true
	}

	upstream := setUpstreamRoutes()

	var missingFromCSV []string
	for route := range upstream {
		if !csv[route] {
			missingFromCSV = append(missingFromCSV, route)
		}
	}

	var orphans []string
	for route := range csv {
		if !upstream[route] {
			orphans = append(orphans, route)
		}
	}

	sort.Strings(missingFromCSV)
	sort.Strings(orphans)

	if len(missingFromCSV) > 0 || len(orphans) > 0 {
		if len(missingFromCSV) > 0 {
			t.Errorf("routes registered in code but MISSING from testdata/route_access.csv:\n  %s", strings.Join(missingFromCSV, "\n  "))
		}
		if len(orphans) > 0 {
			t.Errorf("routes in testdata/route_access.csv with NO matching registration:\n  %s", strings.Join(orphans, "\n  "))
		}
	}
}
