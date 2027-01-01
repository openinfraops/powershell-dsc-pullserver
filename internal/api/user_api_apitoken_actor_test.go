package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/testutil"

	_ "modernc.org/sqlite"
)

// newUserActorTestDB creates an in-memory SQLite DB with a `users` table that
// carries the columns used by the user-management handlers (id, email, is_active)
// plus the `audit` table written on every change.
func newUserActorTestDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", testutil.UniqueMemoryDSN(t))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { database.Close() })
	stmts := []string{
		testutil.UserSessionsDDL,
		`CREATE TABLE user_api_tokens (id INTEGER PRIMARY KEY, user_id INTEGER)`,
		`CREATE TABLE users (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			email TEXT NOT NULL UNIQUE,
			password_hash TEXT NOT NULL,
			first_name TEXT,
			last_name TEXT,
			role TEXT,
			is_active BOOLEAN DEFAULT 1,
			last_logon_date TIMESTAMP,
			source TEXT
		)`,
		`CREATE TABLE authentication_settings (id INTEGER, password_min_length INTEGER, password_require_upper INTEGER, password_require_lower INTEGER, password_require_digit INTEGER, password_require_special INTEGER, password_refuse_personal INTEGER)`,
		`INSERT INTO authentication_settings VALUES (1, 12, 0, 0, 0, 0, 1)`,
		`CREATE TABLE audit (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_email TEXT,
			action TEXT,
			target TEXT,
			details TEXT,
			before_value TEXT,
			after_value TEXT,
			ip_address TEXT,
			created_at TIMESTAMP
		)`,
	}
	for _, s := range stmts {
		if _, err := database.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}
	return database
}

// setUserActorAppConfig installs a minimal AppConfig (sqlite driver) used by the
// user-management handlers to resolve the audit driver.
func setUserActorAppConfig(t *testing.T) {
	t.Helper()
	old := config.Current
	config.Current = &config.AppConfig{Database: config.DBConfig{Driver: "sqlite"}}
	t.Cleanup(func() { config.Current = old })
}

// seedUserRow inserts a user and returns its id.
func seedUserRow(t *testing.T, database *sql.DB, email, passwordHash string) int64 {
	t.Helper()
	res, err := database.Exec(`INSERT INTO users (email, password_hash) VALUES (?, ?)`, email, passwordHash)
	if err != nil {
		t.Fatalf("seed user %q: %v", email, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("last insert id: %v", err)
	}
	return id
}

// lastAuditActor returns the user_email of the most recent audit row.
func lastAuditActor(t *testing.T, database *sql.DB) string {
	t.Helper()
	var actor string
	if err := database.QueryRow(`SELECT user_email FROM audit ORDER BY id DESC LIMIT 1`).Scan(&actor); err != nil {
		t.Fatalf("query last audit actor: %v", err)
	}
	return actor
}

// withAPITokenContext simulates the API-token authentication middleware, which
// stores the authenticated user id as an int64 in the request context.
func withAPITokenContext(req *http.Request, userID int64) *http.Request {
	return req.WithContext(context.WithValue(req.Context(), "userId", userID))
}

// TestChangeUserPasswordAudit_APITokenActorResolved verifies that a password
// change performed through an API token is attributed to the token owner's email
// (the int64 user id is resolved to the account), not to the "?" fallback.
func TestChangeUserPasswordAudit_APITokenActorResolved(t *testing.T) {
	database := newUserActorTestDB(t)
	setUserActorAppConfig(t)
	actorID := seedUserRow(t, database, "admin-api@example.com", "x")
	targetID := seedUserRow(t, database, "target@example.com", "oldhash")

	body, _ := json.Marshal(map[string]string{"new_password": "NewSecret123!"})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/users/"+itoa(targetID)+"/password", strings.NewReader(string(body)))
	req.SetPathValue("id", itoa(targetID))
	req = withAPITokenContext(req, actorID)

	rec := httptest.NewRecorder()
	ChangeUserPasswordHandler(database)(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	if actor := lastAuditActor(t, database); actor != "admin-api@example.com" {
		t.Fatalf("expected actor %q, got %q", "admin-api@example.com", actor)
	}
}

// TestDeleteUserAudit_APITokenActorResolved verifies a user deletion performed
// through an API token is attributed to the token owner.
func TestDeleteUserAudit_APITokenActorResolved(t *testing.T) {
	database := newUserActorTestDB(t)
	setUserActorAppConfig(t)
	actorID := seedUserRow(t, database, "admin-api@example.com", "x")
	targetID := seedUserRow(t, database, "delete-me@example.com", "oldhash")

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/users/"+itoa(targetID), nil)
	req.SetPathValue("id", itoa(targetID))
	req = withAPITokenContext(req, actorID)

	rec := httptest.NewRecorder()
	DeleteUserHandler(database)(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	if actor := lastAuditActor(t, database); actor != "admin-api@example.com" {
		t.Fatalf("expected actor %q, got %q", "admin-api@example.com", actor)
	}
}

// TestSetUserActiveAudit_APITokenActorResolved verifies activation/deactivation
// through an API token is attributed to the token owner.
func TestSetUserActiveAudit_APITokenActorResolved(t *testing.T) {
	database := newUserActorTestDB(t)
	setUserActorAppConfig(t)
	actorID := seedUserRow(t, database, "admin-api@example.com", "x")
	targetID := seedUserRow(t, database, "toggle@example.com", "oldhash")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/users/"+itoa(targetID)+"/active?active=true", nil)
	req.SetPathValue("id", itoa(targetID))
	req = withAPITokenContext(req, actorID)

	rec := httptest.NewRecorder()
	SetUserActiveHandler(database)(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	if actor := lastAuditActor(t, database); actor != "admin-api@example.com" {
		t.Fatalf("expected actor %q, got %q", "admin-api@example.com", actor)
	}
}

// itoa formats an int64 as a decimal string for URL path interpolation.
func itoa(v int64) string {
	return strconv.FormatInt(v, 10)
}

// TestCreateUserAudit_APITokenActorResolved verifies that creating a user writes
// an audited "create" event attributed to the token owner, and that neither the
// plaintext password nor its hash is ever logged.
func TestCreateUserAudit_APITokenActorResolved(t *testing.T) {
	database := newUserActorTestDB(t)
	setUserActorAppConfig(t)
	actorID := seedUserRow(t, database, "admin-api@example.com", "x")

	body := `{"first_name":"New","last_name":"User","email":"created@example.com","password":"SuperSecret123!","role":"operator","is_active":"1"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/users", strings.NewReader(body))
	req = withAPITokenContext(req, actorID)

	rec := httptest.NewRecorder()
	CreateUserHandler(database)(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	var action, target, details, ip string
	if err := database.QueryRow(`SELECT action, target, details, ip_address FROM audit ORDER BY id DESC LIMIT 1`).Scan(&action, &target, &details, &ip); err != nil {
		t.Fatalf("query audit: %v", err)
	}
	if action != "create" || target != "user" {
		t.Fatalf("expected action=create target=user, got %q/%q", action, target)
	}
	if actor := lastAuditActor(t, database); actor != "admin-api@example.com" {
		t.Fatalf("expected actor %q, got %q", "admin-api@example.com", actor)
	}
	if strings.Contains(details, "SuperSecret123!") || strings.Contains(details, "$2") {
		t.Fatalf("audit details must not contain the password or its hash: %q", details)
	}
}

// TestUpdateUserAudit_APITokenActorResolved verifies that updating a user writes
// an audited "update" event attributed to the token owner, and that no
// password/hash is logged.
func TestUpdateUserAudit_APITokenActorResolved(t *testing.T) {
	database := newUserActorTestDB(t)
	setUserActorAppConfig(t)
	actorID := seedUserRow(t, database, "admin-api@example.com", "x")
	targetID := seedUserRow(t, database, "update-me@example.com", "oldhash")

	body := `{"first_name":"Updated","last_name":"Name","email":"updated@example.com","role":"admin","is_active":true,"last_logon_date":null}`
	req := httptest.NewRequest(http.MethodPut, "/api/v1/users/"+itoa(targetID), strings.NewReader(body))
	req.SetPathValue("id", itoa(targetID))
	req = withAPITokenContext(req, actorID)

	rec := httptest.NewRecorder()
	UpdateUserHandler(database)(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	var action, target, details string
	if err := database.QueryRow(`SELECT action, target, details FROM audit ORDER BY id DESC LIMIT 1`).Scan(&action, &target, &details); err != nil {
		t.Fatalf("query audit: %v", err)
	}
	if action != "update" || target != "user" {
		t.Fatalf("expected action=update target=user, got %q/%q", action, target)
	}
	if actor := lastAuditActor(t, database); actor != "admin-api@example.com" {
		t.Fatalf("expected actor %q, got %q", "admin-api@example.com", actor)
	}
	if strings.Contains(details, "oldhash") || strings.Contains(details, "$2") {
		t.Fatalf("audit details must not contain a password/hash: %q", details)
	}
}

// The three routes answer 409, with the reason, for the last active administrator.
func TestLastAdminIsRefused(t *testing.T) {
	database := newUserActorTestDB(t)
	setUserActorAppConfig(t)
	id := seedUserRow(t, database, "root@example.com", "x")
	if _, err := database.Exec(`UPDATE users SET role = 'admin', is_active = 1 WHERE id = ?`, id); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		handler             http.HandlerFunc
		method, query, body string
	}{
		"delete":  {DeleteUserHandler(database), http.MethodDelete, "", ""},
		"disable": {SetUserActiveHandler(database), http.MethodPost, "?active=0", ""},
		"update":  {UpdateUserHandler(database), http.MethodPut, "", `{"email":"root@example.com","role":"user","is_active":true}`},
	} {
		req := httptest.NewRequest(c.method, "/api/v1/users/"+itoa(id)+c.query, strings.NewReader(c.body))
		req.SetPathValue("id", itoa(id))
		rec := httptest.NewRecorder()
		c.handler(rec, withAPITokenContext(req, id))
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "last active administrator") {
			t.Errorf("%s: %d %s, want 409 with the reason", name, rec.Code, rec.Body)
		}
	}
	var n int
	if err := database.QueryRow(`SELECT COUNT(*) FROM audit`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d audit entries for refused changes, want none (%v)", n, err)
	}
}
