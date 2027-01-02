package api

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

func latestTokenID(t *testing.T, db *sql.DB, userID int64) int64 {
	t.Helper()
	var id int64
	if err := db.QueryRow(`SELECT id FROM user_api_tokens WHERE user_id = ? ORDER BY id DESC LIMIT 1`, userID).Scan(&id); err != nil {
		t.Fatalf("query token id for user %d: %v", userID, err)
	}
	return id
}

// TestCreateUserAPIToken covers creation: a user for its own id, another id ->
// 403, an admin for any id, and that the DB stores only a SHA-256 hash (the
// plaintext is returned exactly once, at creation).
func TestCreateUserAPIToken(t *testing.T) {
	db := setupMigratedAPI(t)
	_, adminTok := seedUser(t, db, "admin@x.local", "admin")
	userID, userTok := seedUser(t, db, "user@x.local", "user")
	otherID, _ := seedUser(t, db, "other@x.local", "user")

	createReq := func(tok string, callerID, targetID int64) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		CreateUserAPITokenHandler(db)(w, apiTokenReqPath(http.MethodPost,
			"/api/v1/users/"+strconv.FormatInt(targetID, 10)+"/tokens", tok, callerID,
			strings.NewReader(`{"label":"laptop"}`), map[string]string{"id": strconv.FormatInt(targetID, 10)}))
		return w
	}

	// User creates for its own id -> 200 and the plaintext is returned once.
	w := createReq(userTok, userID, userID)
	if w.Code != http.StatusOK {
		t.Fatalf("user create own: status %d (body=%s)", w.Code, w.Body.String())
	}
	var resp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal create response: %v", err)
	}
	if resp.Token == "" {
		t.Fatal("create response has no token")
	}

	// The database stores only a hash, never the plaintext.
	var sha string
	if err := db.QueryRow(`SELECT token_sha256 FROM user_api_tokens WHERE user_id = ? ORDER BY id DESC LIMIT 1`, userID).Scan(&sha); err != nil {
		t.Fatalf("read token_sha256: %v", err)
	}
	if sha == "" || sha == resp.Token {
		t.Fatalf("token_sha256 must be a hash distinct from the plaintext (sha=%q)", sha)
	}

	// The newly created token authenticates.
	if uid, err := store.CheckAPIToken(db, resp.Token); err != nil || uid != userID {
		t.Fatalf("created token should authenticate as user %d, got uid=%d err=%v", userID, uid, err)
	}

	// A different (non-admin) user cannot create a token for another id.
	if w := createReq(userTok, userID, otherID); w.Code != http.StatusForbidden {
		t.Fatalf("user create for other: status %d, want 403", w.Code)
	}

	// An admin can create a token for any id.
	if w := createReq(adminTok, 0, otherID); w.Code != http.StatusOK {
		t.Fatalf("admin create for other: status %d, want 200 (body=%s)", w.Code, w.Body.String())
	}
}

// TestListUserAPITokens covers listing: own id -> 200 with no plaintext; another
// id -> 403; admin for any id -> 200.
func TestListUserAPITokens(t *testing.T) {
	db := setupMigratedAPI(t)
	_, adminTok := seedUser(t, db, "admin@x.local", "admin")
	userID, userTok := seedUser(t, db, "user@x.local", "user")
	otherID, _ := seedUser(t, db, "other@x.local", "user")

	listReq := func(tok string, callerID, targetID int64) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		ListUserAPITokensHandler(db)(w, apiTokenReqPath(http.MethodGet,
			"/api/v1/users/"+strconv.FormatInt(targetID, 10)+"/tokens", tok, callerID,
			nil, map[string]string{"id": strconv.FormatInt(targetID, 10)}))
		return w
	}

	// User lists its own tokens -> 200, and the plaintext token never appears.
	w := listReq(userTok, userID, userID)
	if w.Code != http.StatusOK {
		t.Fatalf("user list own: status %d (body=%s)", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), userTok) {
		t.Fatalf("list response must not contain the plaintext token")
	}
	var tokens []map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &tokens); err != nil {
		t.Fatalf("unmarshal list response: %v", err)
	}
	if len(tokens) == 0 {
		t.Fatal("expected at least one token")
	}

	// A non-admin cannot list another user's tokens.
	if w := listReq(userTok, userID, otherID); w.Code != http.StatusForbidden {
		t.Fatalf("user list other: status %d, want 403", w.Code)
	}

	// An admin can list any user's tokens.
	if w := listReq(adminTok, 0, otherID); w.Code != http.StatusOK {
		t.Fatalf("admin list other: status %d, want 200", w.Code)
	}
}

// TestRevokeUserAPIToken covers revoking own (204), another id -> 403, and that
// a revoked token no longer authenticates.
func TestRevokeUserAPIToken(t *testing.T) {
	db := setupMigratedAPI(t)
	_, adminTok := seedUser(t, db, "admin@x.local", "admin")
	userID, userTok := seedUser(t, db, "user@x.local", "user")
	otherID, _ := seedUser(t, db, "other@x.local", "user")

	// The user creates a disposable token it will revoke.
	createW := httptest.NewRecorder()
	CreateUserAPITokenHandler(db)(createW, apiTokenReqPath(http.MethodPost,
		"/api/v1/users/"+strconv.FormatInt(userID, 10)+"/tokens", userTok, userID,
		strings.NewReader(`{"label":"revoke-me"}`), map[string]string{"id": strconv.FormatInt(userID, 10)}))
	if createW.Code != http.StatusOK {
		t.Fatalf("create: status %d (body=%s)", createW.Code, createW.Body.String())
	}
	var resp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(createW.Body.Bytes(), &resp)
	tokenID := latestTokenID(t, db, userID)

	// Revoke the user's own token -> 204.
	revokeW := httptest.NewRecorder()
	RevokeUserAPITokenHandler(db)(revokeW, apiTokenReqPath(http.MethodPost,
		"/api/v1/users/"+strconv.FormatInt(userID, 10)+"/tokens/"+strconv.FormatInt(tokenID, 10)+"/revoke",
		userTok, userID, nil, map[string]string{"id": strconv.FormatInt(userID, 10), "tokenid": strconv.FormatInt(tokenID, 10)}))
	if revokeW.Code != http.StatusNoContent {
		t.Fatalf("revoke own: status %d, want 204", revokeW.Code)
	}

	// The revoked token no longer authenticates on a protected route.
	if uid, err := store.CheckAPIToken(db, resp.Token); err == nil || uid > 0 {
		t.Fatalf("revoked token should no longer authenticate (uid=%d err=%v)", uid, err)
	}

	// A non-admin cannot revoke another user's token.
	otherTokenID := latestTokenID(t, db, otherID)
	revokeOtherW := httptest.NewRecorder()
	RevokeUserAPITokenHandler(db)(revokeOtherW, apiTokenReqPath(http.MethodPost,
		"/api/v1/users/"+strconv.FormatInt(otherID, 10)+"/tokens/"+strconv.FormatInt(otherTokenID, 10)+"/revoke",
		userTok, userID, nil, map[string]string{"id": strconv.FormatInt(otherID, 10), "tokenid": strconv.FormatInt(otherTokenID, 10)}))
	if revokeOtherW.Code != http.StatusForbidden {
		t.Fatalf("user revoke other: status %d, want 403", revokeOtherW.Code)
	}

	// An admin can revoke the other user's token.
	revokeAdminW := httptest.NewRecorder()
	RevokeUserAPITokenHandler(db)(revokeAdminW, apiTokenReqPath(http.MethodPost,
		"/api/v1/users/"+strconv.FormatInt(otherID, 10)+"/tokens/"+strconv.FormatInt(otherTokenID, 10)+"/revoke",
		adminTok, 0, nil, map[string]string{"id": strconv.FormatInt(otherID, 10), "tokenid": strconv.FormatInt(otherTokenID, 10)}))
	if revokeAdminW.Code != http.StatusNoContent {
		t.Fatalf("admin revoke other: status %d, want 204", revokeAdminW.Code)
	}
}

// TestDeleteUserAPIToken covers deleting own (204), another id -> 403, and that
// the token row is hard-deleted.
func TestDeleteUserAPIToken(t *testing.T) {
	db := setupMigratedAPI(t)
	userID, userTok := seedUser(t, db, "user@x.local", "user")
	otherID, _ := seedUser(t, db, "other@x.local", "user")

	createW := httptest.NewRecorder()
	CreateUserAPITokenHandler(db)(createW, apiTokenReqPath(http.MethodPost,
		"/api/v1/users/"+strconv.FormatInt(userID, 10)+"/tokens", userTok, userID,
		strings.NewReader(`{"label":"delete-me"}`), map[string]string{"id": strconv.FormatInt(userID, 10)}))
	if createW.Code != http.StatusOK {
		t.Fatalf("create: status %d", createW.Code)
	}
	tokenID := latestTokenID(t, db, userID)

	// Delete the user's own token -> 204.
	delW := httptest.NewRecorder()
	DeleteUserAPITokenHandler(db)(delW, apiTokenReqPath(http.MethodDelete,
		"/api/v1/users/"+strconv.FormatInt(userID, 10)+"/tokens/"+strconv.FormatInt(tokenID, 10),
		userTok, userID, nil, map[string]string{"id": strconv.FormatInt(userID, 10), "tokenid": strconv.FormatInt(tokenID, 10)}))
	if delW.Code != http.StatusNoContent {
		t.Fatalf("delete own: status %d, want 204", delW.Code)
	}
	var n int
	_ = db.QueryRow(`SELECT COUNT(*) FROM user_api_tokens WHERE id = ?`, tokenID).Scan(&n)
	if n != 0 {
		t.Fatalf("deleted token still present in the database (count=%d)", n)
	}

	// A non-admin cannot delete another user's token.
	otherTokenID := latestTokenID(t, db, otherID)
	delOtherW := httptest.NewRecorder()
	DeleteUserAPITokenHandler(db)(delOtherW, apiTokenReqPath(http.MethodDelete,
		"/api/v1/users/"+strconv.FormatInt(otherID, 10)+"/tokens/"+strconv.FormatInt(otherTokenID, 10),
		userTok, userID, nil, map[string]string{"id": strconv.FormatInt(otherID, 10), "tokenid": strconv.FormatInt(otherTokenID, 10)}))
	if delOtherW.Code != http.StatusForbidden {
		t.Fatalf("user delete other: status %d, want 403", delOtherW.Code)
	}
}
