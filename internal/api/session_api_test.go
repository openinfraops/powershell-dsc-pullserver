package api

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// mintSessionToken records a console session for the account and signs its JWT with
// the configured test secret.
func mintSessionToken(t *testing.T, db *sql.DB, email, role string, authTime, exp time.Time) string {
	t.Helper()
	claims := jwt.MapClaims{
		"sub":       email,
		"role":      role,
		"exp":       exp.Unix(),
		"auth_time": authTime.Unix(),
		"iat":       authTime.Unix(),
		"sid":       testutil.OpenUserSession(t, db, email),
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	s, err := tok.SignedString([]byte(config.Current.WebUI.SharedAccessSecret))
	if err != nil {
		t.Fatalf("sign session token: %v", err)
	}
	return s
}

func parseSessionToken(t *testing.T, raw string) jwt.MapClaims {
	t.Helper()
	tok, err := jwt.Parse(raw, func(token *jwt.Token) (interface{}, error) {
		return []byte(config.Current.WebUI.SharedAccessSecret), nil
	})
	if err != nil || !tok.Valid {
		t.Fatalf("parse refreshed token: %v", err)
	}
	claims, ok := tok.Claims.(jwt.MapClaims)
	if !ok {
		t.Fatalf("unexpected claims type")
	}
	return claims
}

func refreshCookieReq(token, origin string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/session/refresh", nil)
	req.AddCookie(&http.Cookie{Name: "jwt_token", Value: token})
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	return req
}

// setupRefreshTest wires the test secret + a user and returns the db.
func TestSessionRefreshKeepsAuthTimeAndRole(t *testing.T) {
	db := setupMigratedAPI(t)
	config.Current.WebUI.SharedAccessSecret = "session-test-secret"
	seedUser(t, db, "admin@x.local", "admin")

	now := time.Now()
	tok := mintSessionToken(t, db, "admin@x.local", "admin", now.Add(-10*time.Minute), now.Add(50*time.Minute))

	w := httptest.NewRecorder()
	SessionRefreshHandler(db)(w, refreshCookieReq(tok, "http://example.com"))
	if w.Code != http.StatusOK {
		t.Fatalf("refresh: status %d, want 200 (body=%s)", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if resp["role"] != "admin" {
		t.Fatalf("role = %v, want admin", resp["role"])
	}
	if resp["session_idle_minutes"] != float64(60) {
		t.Fatalf("session_idle_minutes = %v, want 60", resp["session_idle_minutes"])
	}

	// Cookie attributes must be unchanged (HttpOnly, Secure, SameSite=Lax).
	cookies := w.Result().Cookies()
	var c *http.Cookie
	for _, ck := range cookies {
		if ck.Name == "jwt_token" {
			c = ck
			break
		}
	}
	if c == nil {
		t.Fatalf("refresh must set the jwt_token cookie, got %d cookies", len(cookies))
	}
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("cookie attributes changed: name=%s HttpOnly=%v Secure=%v SameSite=%v", c.Name, c.HttpOnly, c.Secure, c.SameSite)
	}

	// The refreshed token keeps the absolute session start and the current role.
	claims := parseSessionToken(t, c.Value)
	authTime := int64(claims["auth_time"].(float64))
	if authTime != now.Add(-10*time.Minute).Unix() {
		t.Fatalf("auth_time changed: %d != %d", authTime, now.Add(-10*time.Minute).Unix())
	}
	if claims["role"] != "admin" {
		t.Fatalf("token role = %v, want admin", claims["role"])
	}
}

func TestSessionRefreshRefusesPastMax(t *testing.T) {
	db := setupMigratedAPI(t)
	config.Current.WebUI.SharedAccessSecret = "session-test-secret"
	seedUser(t, db, "admin@x.local", "admin")

	now := time.Now()
	// Valid expiry but an absolute start beyond session_max_hours (12h) -> 401.
	tok := mintSessionToken(t, db, "admin@x.local", "admin", now.Add(-13*time.Hour), now.Add(50*time.Minute))

	w := httptest.NewRecorder()
	SessionRefreshHandler(db)(w, refreshCookieReq(tok, "http://example.com"))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("refresh past max: status %d, want 401 (body=%s)", w.Code, w.Body.String())
	}
}

func TestSessionRefreshRefusesInactiveUser(t *testing.T) {
	db := setupMigratedAPI(t)
	config.Current.WebUI.SharedAccessSecret = "session-test-secret"
	seedUser(t, db, "admin@x.local", "admin")
	now := time.Now()
	tok := mintSessionToken(t, db, "admin@x.local", "admin", now.Add(-10*time.Minute), now.Add(50*time.Minute))
	// Deactivate the account AFTER the token was issued (GHSA-5x62).
	if _, err := db.Exec("UPDATE users SET is_active = 0 WHERE email = 'admin@x.local'"); err != nil {
		t.Fatalf("deactivate user: %v", err)
	}

	w := httptest.NewRecorder()
	SessionRefreshHandler(db)(w, refreshCookieReq(tok, "http://example.com"))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("refresh inactive user: status %d, want 401 (body=%s)", w.Code, w.Body.String())
	}
}

func TestSessionRefreshRereadsRoleAfterDemotion(t *testing.T) {
	db := setupMigratedAPI(t)
	config.Current.WebUI.SharedAccessSecret = "session-test-secret"
	seedUser(t, db, "admin@x.local", "admin")
	// Demote the user; the refreshed token must reflect it immediately.
	if _, err := db.Exec("UPDATE users SET role = 'user' WHERE email = 'admin@x.local'"); err != nil {
		t.Fatalf("demote user: %v", err)
	}

	now := time.Now()
	tok := mintSessionToken(t, db, "admin@x.local", "admin", now.Add(-10*time.Minute), now.Add(50*time.Minute))

	w := httptest.NewRecorder()
	SessionRefreshHandler(db)(w, refreshCookieReq(tok, "http://example.com"))
	if w.Code != http.StatusOK {
		t.Fatalf("refresh after demotion: status %d, want 200 (body=%s)", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp["role"] != "user" {
		t.Fatalf("role = %v, want user (re-read after demotion)", resp["role"])
	}
}

func TestSessionRefreshRefusesAPITokenClient(t *testing.T) {
	db := setupMigratedAPI(t)
	config.Current.WebUI.SharedAccessSecret = "session-test-secret"
	seedUser(t, db, "admin@x.local", "admin")

	// A Bearer header (API client) must be refused: API clients keep their own token.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/session/refresh", nil)
	req.Header.Set("Authorization", "Bearer some-token")
	w := httptest.NewRecorder()
	SessionRefreshHandler(db)(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("API-token refresh: status %d, want 401 (body=%s)", w.Code, w.Body.String())
	}
}

func TestSessionRefreshCrossOriginRefused(t *testing.T) {
	db := setupMigratedAPI(t)
	config.Current.WebUI.SharedAccessSecret = "session-test-secret"
	seedUser(t, db, "admin@x.local", "admin")

	now := time.Now()
	tok := mintSessionToken(t, db, "admin@x.local", "admin", now.Add(-10*time.Minute), now.Add(50*time.Minute))

	// A cross-origin POST (hostile sibling origin) is a CSRF attempt -> 403.
	w := httptest.NewRecorder()
	SessionRefreshHandler(db)(w, refreshCookieReq(tok, "https://evil.example"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("cross-origin refresh: status %d, want 403 (body=%s)", w.Code, w.Body.String())
	}
}

func TestSessionRefreshMissingCookie(t *testing.T) {
	db := setupMigratedAPI(t)
	config.Current.WebUI.SharedAccessSecret = "session-test-secret"
	seedUser(t, db, "admin@x.local", "admin")

	w := httptest.NewRecorder()
	SessionRefreshHandler(db)(w, refreshCookieReq("", "http://example.com"))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("refresh missing cookie: status %d, want 401 (body=%s)", w.Code, w.Body.String())
	}
}
