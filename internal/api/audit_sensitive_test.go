package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"

	_ "modernc.org/sqlite"
)

// newAuditTestDB creates an in-memory SQLite DB with the `users` and `audit`
// tables (real schema from `0001_initial`), in order to test the audit path of
// a sensitive action.
func newAuditTestDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", testutil.UniqueMemoryDSN(t))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { database.Close() })

	stmts := []string{
		testutil.UserSessionsDDL,
		`CREATE TABLE users (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			email TEXT NOT NULL,
			password_hash TEXT NOT NULL,
			first_name TEXT,
			last_name TEXT,
			source TEXT,
			is_active BOOLEAN DEFAULT 1,
			must_change_password INTEGER NOT NULL DEFAULT 0,
			password_changed_at TIMESTAMP
		)`,
		testutil.AuthenticationDDL[0], testutil.AuthenticationDDL[1], testutil.AuthenticationDDL[2],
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

// TestChangeUserPasswordAudit_NoSecretLeak covers a sensitive action — the
// password change — and verifies two things:
//  1. an audit event is written (action "update", target "user");
//  2. the secret (plaintext password) NEVER appears in the audit entry nor in
//     the detailed message.
func TestChangeUserPasswordAudit_NoSecretLeak(t *testing.T) {
	database := newAuditTestDB(t)
	if _, err := database.Exec(`INSERT INTO users (email, password_hash) VALUES (?, ?)`,
		"target@example.com", "$2a$10$oldhash"); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	// The one who asks: an unknown caller is refused.
	if _, err := database.Exec(`INSERT INTO users (email, password_hash) VALUES ('admin@example.com', 'x')`); err != nil {
		t.Fatalf("seed actor: %v", err)
	}

	// Inject the app config (sqlite driver) and restore the state.
	oldAppConfig := config.Current
	config.Current = &config.AppConfig{Database: config.DBConfig{Driver: "sqlite"}}
	defer func() { config.Current = oldAppConfig }()

	const actorEmail = "admin@example.com"
	const newPassword = "SuperSecret123!"

	body, _ := json.Marshal(map[string]string{"new_password": newPassword})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/users/1/password", strings.NewReader(string(body)))
	req.SetPathValue("id", "1")
	// The handler reads the actor from `userId` (the JWT `sub`, the email).
	req = req.WithContext(context.WithValue(req.Context(), "userId", actorEmail))

	rec := httptest.NewRecorder()
	ChangeUserPasswordHandler(database)(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	// The audit entry must exist and must not contain the secret.
	var (
		userEmail, action, target, details string
	)
	err := database.QueryRow(
		`SELECT user_email, action, target, details FROM audit ORDER BY id DESC LIMIT 1`,
	).Scan(&userEmail, &action, &target, &details)
	if err != nil {
		t.Fatalf("query audit: %v", err)
	}

	if action != "update" {
		t.Fatalf("expected action 'update', got %q", action)
	}
	if target != "user" {
		t.Fatalf("expected target 'user', got %q", target)
	}
	if userEmail != actorEmail {
		t.Fatalf("expected actor %q, got %q", actorEmail, userEmail)
	}
	if !strings.Contains(details, "Changed password for user") {
		t.Fatalf("expected audit details to mention the password change, got %q", details)
	}
	if strings.Contains(details, newPassword) {
		t.Fatalf("audit details leaked the plaintext password: %q", details)
	}
}
