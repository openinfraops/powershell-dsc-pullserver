package api

import (
	"context"
	"database/sql"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// adminOnlyForTest replicates the production route-level admin gate
// (routes.RegisterWebRoutes' unexported `adminOnly` closure) so handlers that
// rely on the middleware — and therefore have no internal auth.IsAdmin check —
// can be tested for the 403 that a non-admin gets.
func adminOnlyForTest(db *sql.DB) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !auth.IsAdmin(r, db) {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// jwtAuthForTest replicates the API-token branch of the production auth
// middleware (auth.JwtOrAPITokenAuthMiddleware) so a handler that relies on the
// middleware for authentication can be tested for the 401 that a missing/invalid
// credential gets.
func jwtAuthForTest(db *sql.DB) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authz := r.Header.Get("Authorization")
			if !strings.HasPrefix(authz, "Token ") {
				http.Error(w, "Missing or invalid Authorization header", http.StatusUnauthorized)
				return
			}
			tok := strings.TrimPrefix(authz, "Token ")
			uid, err := store.CheckAPIToken(db, tok)
			if err != nil || uid <= 0 {
				http.Error(w, "Invalid or expired API token", http.StatusUnauthorized)
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), "userId", uid))
			next.ServeHTTP(w, r)
		})
	}
}

// setupMigratedAPI opens an in-memory SQLite DB with the full production schema
// and points config.Current at it (driver sqlite), so handlers that audit or read
// config.Current.Database.Driver work.
func setupMigratedAPI(t *testing.T) *sql.DB {
	t.Helper()
	db := testutil.SetupMigratedDB(t)
	old := config.Current
	config.Current = &config.AppConfig{Database: config.DBConfig{Driver: "sqlite"}}
	t.Cleanup(func() { config.Current = old })
	return db
}

// seedUser inserts a user with the given role and a fresh API token, returning
// the user id and the plaintext token.
func seedUser(t *testing.T, db *sql.DB, email, role string) (int64, string) {
	t.Helper()
	res, err := db.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role) VALUES (?, ?, ?, ?, ?)`,
		"Test", "User", email, "x", role)
	if err != nil {
		t.Fatalf("insert user %s: %v", email, err)
	}
	uid, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("last insert id: %v", err)
	}
	tok, err := store.GenerateAPIToken()
	if err != nil {
		t.Fatalf("generate token: %v", err)
	}
	if err := store.StoreAPIToken(db, uid, tok, "test", store.APITokenEnd(365)); err != nil {
		t.Fatalf("store token: %v", err)
	}
	return uid, tok
}

// apiTokenReq builds an HTTP request authenticated with an API token, setting the
// "userId" context value to the integer user id (matching the production
// middleware's API-token path, so isAdminOrSelf / callerUserID resolve it).
func apiTokenReq(method, url, token string, userID int64, body io.Reader) *http.Request {
	req := httptest.NewRequest(method, url, body)
	req.Header.Set("Authorization", "Token "+token)
	if userID > 0 {
		req = req.WithContext(context.WithValue(req.Context(), "userId", userID))
	}
	return req
}

// apiTokenReqPath builds an API-token request and records the path values (id /
// tokenid) the handlers read via r.PathValue.
func apiTokenReqPath(method, url, token string, userID int64, body io.Reader, pathValues map[string]string) *http.Request {
	req := apiTokenReq(method, url, token, userID, body)
	for k, v := range pathValues {
		req.SetPathValue(k, v)
	}
	return req
}

// itob formats an int64 id as its decimal string (for building URLs / path values).
func itob(id int64) string {
	return strconv.FormatInt(id, 10)
}
