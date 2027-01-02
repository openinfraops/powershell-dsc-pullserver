package auth

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	_ "modernc.org/sqlite"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

var isactiveDBSec uint64

// openIsActiveDB returns an in-memory SQLite DB with just the users table and a
// unique name so each test is isolated under the shared cache.
func openIsActiveDB(t *testing.T) *sql.DB {
	t.Helper()
	n := atomic.AddUint64(&isactiveDBSec, 1)
	database, err := sql.Open("sqlite", "file:isactive_"+itoa(n)+"?mode=memory&cache=shared")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { database.Close() })
	if _, err := database.Exec(`CREATE TABLE users (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		email TEXT NOT NULL UNIQUE,
		password_hash TEXT NOT NULL,
		is_active BOOLEAN DEFAULT 1,
		role TEXT DEFAULT 'user', source TEXT DEFAULT 'local', must_change_password INTEGER DEFAULT 0, password_changed_at TIMESTAMP)`); err != nil {
		t.Fatalf("create users table: %v", err)
	}
	if _, err := database.Exec(`CREATE TABLE authentication_settings (id INTEGER, password_max_age_days INTEGER)`); err != nil {
		t.Fatalf("create authentication_settings: %v", err)
	}
	if _, err := database.Exec(`CREATE TABLE user_sessions (id TEXT PRIMARY KEY, user_id INTEGER, created_at TIMESTAMP, expires_at TIMESTAMP)`); err != nil {
		t.Fatalf("create user_sessions table: %v", err)
	}
	return database
}

func seedUser(t *testing.T, dbConn *sql.DB, email, role string, active bool) {
	t.Helper()
	act := 0
	if active {
		act = 1
	}
	if _, err := dbConn.Exec(`INSERT INTO users (email, password_hash, is_active, role) VALUES (?, ?, ?, ?)`,
		email, "x", act, role); err != nil {
		t.Fatalf("insert user: %v", err)
	}
}

func itoa(v uint64) string {
	if v == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

func jwtFor(t *testing.T, dbConn *sql.DB, secret, sub string) string {
	t.Helper()
	var userID int64
	if err := dbConn.QueryRow(`SELECT id FROM users WHERE email = ?`, sub).Scan(&userID); err != nil {
		t.Fatalf("find user: %v", err)
	}
	sid, err := store.CreateUserSession(dbConn, userID, "", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("open session: %v", err)
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sid": sid,
		"sub": sub,
		"exp": time.Now().Add(1 * time.Hour).Unix(),
	})
	s, err := tok.SignedString([]byte(secret))
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	return s
}

// TestIsAdmin_JWTRejectsInactiveUser: an account that has been deactivated must
// not be treated as an administrator even while it still holds a valid JWT
// (GHSA-5x62).
func TestIsAdmin_JWTRejectsInactiveUser(t *testing.T) {
	dbConn := openIsActiveDB(t)
	const secret = "test-secret"
	os.Setenv("JWT_SECRET", secret)
	oldCfg := config.Current
	config.Current = &config.AppConfig{}
	t.Cleanup(func() {
		config.Current = oldCfg
		// Do not leak JWT_SECRET into other tests (it is a weak test value and
		// ResolveJWTSecret now honors it, which would otherwise perturb
		// SecurityWarnings / FatalSecurityErrors).
		os.Unsetenv("JWT_SECRET")
	})
	seedUser(t, dbConn, "active@admin.local", "admin", true)
	seedUser(t, dbConn, "dead@admin.local", "admin", true)

	active := jwtFor(t, dbConn, secret, "active@admin.local")
	dead := jwtFor(t, dbConn, secret, "dead@admin.local")
	if _, err := dbConn.Exec(`UPDATE users SET is_active = 0 WHERE email = 'dead@admin.local'`); err != nil {
		t.Fatalf("deactivate: %v", err)
	}

	if !IsAdmin(bearerReq(active), dbConn) {
		t.Fatalf("active admin must be recognized as admin")
	}
	if IsAdmin(bearerReq(dead), dbConn) {
		t.Fatalf("deactivated admin must NOT be recognized as admin via a valid JWT")
	}
}

func bearerReq(token string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	return req
}
