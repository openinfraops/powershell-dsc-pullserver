package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestListUsersHandler covers the route-level admin gate: a non-admin gets 403
// and an admin gets 200 listing the users.
func TestListUsersHandler(t *testing.T) {
	db := setupMigratedAPI(t)
	adminID, adminTok := seedUser(t, db, "admin@x.local", "admin")
	_, userTok := seedUser(t, db, "user@x.local", "user")

	handler := adminOnlyForTest(db)(ListUsersHandler(db))

	// Non-admin -> 403.
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, apiTokenReq(http.MethodGet, "/api/v1/users", userTok, 0, nil))
	if w.Code != http.StatusForbidden {
		t.Fatalf("non-admin list: status %d, want 403", w.Code)
	}

	// Admin -> 200 and the list contains the users.
	w2 := httptest.NewRecorder()
	handler.ServeHTTP(w2, apiTokenReq(http.MethodGet, "/api/v1/users", adminTok, adminID, nil))
	if w2.Code != http.StatusOK {
		t.Fatalf("admin list: status %d, want 200 (body=%s)", w2.Code, w2.Body.String())
	}
	var users []map[string]interface{}
	if err := json.Unmarshal(w2.Body.Bytes(), &users); err != nil {
		t.Fatalf("unmarshal list: %v", err)
	}
	if len(users) != 2 {
		t.Fatalf("expected 2 users, got %d", len(users))
	}
}

// TestGetUserHandler covers the route-level admin gate on a single user: a
// non-admin gets 403, an admin gets the user, and an unknown id is 404.
func TestGetUserHandler(t *testing.T) {
	db := setupMigratedAPI(t)
	adminID, adminTok := seedUser(t, db, "admin@x.local", "admin")
	userID, userTok := seedUser(t, db, "user@x.local", "user")

	handler := adminOnlyForTest(db)(GetUserHandler(db))

	// Non-admin -> 403 on an existing user.
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, apiTokenReqPath(http.MethodGet, "/api/v1/users/"+itob(userID), userTok, 0, nil, map[string]string{"id": itob(userID)}))
	if w.Code != http.StatusForbidden {
		t.Fatalf("non-admin get: status %d, want 403", w.Code)
	}

	// Admin -> 200 with the user's data.
	w2 := httptest.NewRecorder()
	handler.ServeHTTP(w2, apiTokenReqPath(http.MethodGet, "/api/v1/users/"+itob(userID), adminTok, adminID, nil, map[string]string{"id": itob(userID)}))
	if w2.Code != http.StatusOK {
		t.Fatalf("admin get: status %d, want 200 (body=%s)", w2.Code, w2.Body.String())
	}
	var u map[string]interface{}
	if err := json.Unmarshal(w2.Body.Bytes(), &u); err != nil {
		t.Fatalf("unmarshal user: %v", err)
	}
	if u["email"] != "user@x.local" {
		t.Fatalf("email = %v, want user@x.local", u["email"])
	}

	// Admin -> 404 for an unknown id.
	w3 := httptest.NewRecorder()
	handler.ServeHTTP(w3, apiTokenReqPath(http.MethodGet, "/api/v1/users/999999", adminTok, adminID, nil, map[string]string{"id": "999999"}))
	if w3.Code != http.StatusNotFound {
		t.Fatalf("admin get unknown: status %d, want 404", w3.Code)
	}
}

// TestMyUserInfoHandler verifies that the caller's own data is returned and that
// no password hash or token is exposed. It reads userId from the context as a
// string (email), as the JWT middleware stores it.
func TestMyUserInfoHandler(t *testing.T) {
	db := setupMigratedAPI(t)
	_, adminTok := seedUser(t, db, "admin@x.local", "admin")
	userID, userTok := seedUser(t, db, "user@x.local", "user")
	_ = userID

	// The JWT middleware stores the caller's email as the string userId.
	req := apiTokenReq(http.MethodGet, "/api/v1/my", adminTok, 0, nil)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "user@x.local"))
	w := httptest.NewRecorder()
	MyUserInfoHandler(db)(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("myinfo: status %d, want 200 (body=%s)", w.Code, w.Body.String())
	}

	var u map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &u); err != nil {
		t.Fatalf("unmarshal myinfo: %v", err)
	}
	if u["email"] != "user@x.local" {
		t.Fatalf("email = %v, want user@x.local", u["email"])
	}
	// The caller's data never carries the password hash or any token.
	if _, ok := u["password_hash"]; ok {
		t.Fatal("MyUserInfoHandler must not return password_hash")
	}
	if strings.Contains(w.Body.String(), "password_hash") {
		t.Fatal("MyUserInfoHandler response must not mention password_hash")
	}
	if _, ok := u["token"]; ok {
		t.Fatal("MyUserInfoHandler must not return a token")
	}

	// A missing userId (no JWT string in context) is rejected with 401.
	req2 := apiTokenReq(http.MethodGet, "/api/v1/my", userTok, 0, nil)
	req2 = req2.WithContext(context.WithValue(req2.Context(), "userId", int64(userID)))
	w2 := httptest.NewRecorder()
	MyUserInfoHandler(db)(w2, req2)
	if w2.Code != http.StatusUnauthorized {
		t.Fatalf("myinfo with int userId: status %d, want 401 (API-token path)", w2.Code)
	}
}

// TestLogoutHandler verifies logout returns 204 and clears the JWT cookie.
func TestLogoutHandler(t *testing.T) {
	handler := LogoutHandler(setupMigratedAPI(t))
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/logout", nil)
	handler(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("logout: status %d, want 204", w.Code)
	}
	// At least one cleared cookie is produced (jwt_token / token).
	got := w.Result().Cookies()
	if len(got) == 0 {
		t.Fatalf("logout must clear a cookie, got none")
	}
	for _, c := range got {
		if c.MaxAge != -1 {
			t.Fatalf("cookie %s MaxAge = %d, want -1 (expired)", c.Name, c.MaxAge)
		}
	}
}

// The console uses the count to name the accounts with active tokens (#76).
func TestListUsersCountsActiveTokens(t *testing.T) {
	db := setupMigratedAPI(t)
	seedUser(t, db, "one@x.local", "user")
	revoked, _ := seedUser(t, db, "revoked@x.local", "user")
	if _, err := db.Exec(`UPDATE user_api_tokens SET is_active = 0, revoked_at = CURRENT_TIMESTAMP WHERE user_id = ?`, revoked); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	ListUsersHandler(db)(w, httptest.NewRequest(http.MethodGet, "/api/v1/users", nil))
	var users []struct {
		Email           string `json:"email"`
		ActiveAPITokens *int   `json:"active_api_tokens"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &users); err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, u := range users {
		if u.ActiveAPITokens == nil {
			t.Fatalf("%s: no count", u.Email)
		}
		got[u.Email] = *u.ActiveAPITokens
	}
	if got["one@x.local"] != 1 || got["revoked@x.local"] != 0 || len(got) < 2 {
		t.Errorf("active tokens: %v", got)
	}
}
