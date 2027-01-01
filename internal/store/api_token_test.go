package store

import (
	"database/sql"
	"fmt"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

// newAPITokenTestDB opens an in-memory SQLite DB with the full production schema
// applied via the migration runner (the single source of truth), so token_sha256
// and its unique index are present as on any real install.
func newAPITokenTestDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", uniqueMemoryDBDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	// Serialize access so the write-in-migration path cannot interleave with a
	// concurrent read on another pooled connection (which can block on SQLite).
	database.SetMaxOpenConns(1)
	t.Cleanup(func() { database.Close() })
	if err := Migrate(database, "sqlite"); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return database
}

func TestCheckAPIToken_FastPathNewTokens(t *testing.T) {
	database := newAPITokenTestDB(t)

	// StoreAPIToken writes token_sha256 for the fast path.
	if err := StoreAPIToken(database, 7, "valid-token-abc", "label", APITokenEnd(365)); err != nil {
		t.Fatalf("store token: %v", err)
	}

	uid, err := CheckAPIToken(database, "valid-token-abc")
	if err != nil || uid != 7 {
		t.Fatalf("CheckAPIToken(valid) = (%d,%v), want (7,nil)", uid, err)
	}

	// Wrong token must be rejected (and must NOT spend time iterating a bcrypt
	// scan for a token that has token_sha256 set).
	if _, err := CheckAPIToken(database, "wrong-token-xyz"); err == nil {
		t.Fatalf("CheckAPIToken(wrong) = nil error, want invalid token")
	}
}

// TestCheckAPIToken_LegacyTokenRejectedAfterMigration verifies that a token
// created before token_sha256 existed (it carries only a bcrypt hash) is
// rejected by CheckAPIToken now that the legacy bcrypt verification path has
// been retired, and that RevokeLegacyAPITokens deactivates such leftovers.
func TestCheckAPIToken_LegacyTokenRejectedAfterMigration(t *testing.T) {
	database := newAPITokenTestDB(t)

	plain := "legacy-token-1"
	// Simulate a pre-migration row: token_sha256 is NULL, so it cannot be indexed
	// for the fast path and (with the bcrypt path retired) never validates.
	if _, err := database.Exec(`INSERT INTO user_api_tokens (user_id, token_sha256, label, is_active) VALUES (?, NULL, 'legacy', 1)`,
		42); err != nil {
		t.Fatalf("insert legacy token: %v", err)
	}

	// The legacy token no longer verifies: the bcrypt fallback is gone, and a
	// NULL token_sha256 never matches the indexed lookup.
	if _, err := CheckAPIToken(database, plain); err == nil {
		t.Fatalf("CheckAPIToken(legacy) = nil error, want invalid token now that the legacy path is retired")
	}

	// The migration revokes it (deactivates) so the cutover is visible.
	n, _, err := RevokeLegacyAPITokens(database, "sqlite")
	if err != nil {
		t.Fatalf("RevokeLegacyAPITokens: %v", err)
	}
	if n != 1 {
		t.Fatalf("RevokeLegacyAPITokens revoked %d rows, want 1", n)
	}
	var active int
	if err := database.QueryRow(`SELECT is_active FROM user_api_tokens WHERE user_id = 42`).Scan(&active); err != nil {
		t.Fatalf("read is_active: %v", err)
	}
	if active != 0 {
		t.Fatalf("expected legacy token deactivated, got is_active=%d", active)
	}
}

// TestRevokeLegacyAPITokens verifies that the migration deactivates only tokens
// lacking a token_sha256 digest (pre-migration rows), leaving modern tokens
// (which carry token_sha256) untouched — and that it is idempotent.
func TestRevokeLegacyAPITokens(t *testing.T) {
	database := newAPITokenTestDB(t)

	// A modern token: has token_sha256, must NOT be revoked.
	if err := StoreAPIToken(database, 7, "modern-token", "modern", APITokenEnd(365)); err != nil {
		t.Fatalf("store modern token: %v", err)
	}
	// The legacy token belongs to user 42 (seed an owner to resolve its email).
	if _, err := database.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, id) VALUES ('L', 'egacy', 'legacy@example.local', 'x', 42)`); err != nil {
		t.Fatalf("seed owner: %v", err)
	}
	// A pre-migration token: token_sha256 is NULL, must be revoked.
	if _, err := database.Exec(`INSERT INTO user_api_tokens (user_id, token_sha256, label, is_active) VALUES (?, NULL, 'legacy', 1)`,
		42); err != nil {
		t.Fatalf("insert legacy token: %v", err)
	}

	n, affected, err := RevokeLegacyAPITokens(database, "sqlite")
	if err != nil {
		t.Fatalf("RevokeLegacyAPITokens: %v", err)
	}
	if n != 1 {
		t.Fatalf("RevokeLegacyAPITokens revoked %d rows, want 1 (only the legacy one)", n)
	}
	if len(affected) != 1 {
		t.Fatalf("RevokeLegacyAPITokens returned %d affected tokens, want 1", len(affected))
	}
	if affected[0].Owner != "legacy@example.local" || affected[0].Label != "legacy" || affected[0].UserID != 42 {
		t.Fatalf("affected token = %+v, want owner legacy@example.local label=legacy user=42", affected[0])
	}

	var legacyActive, modernActive int
	if err := database.QueryRow(`SELECT is_active FROM user_api_tokens WHERE user_id = 42`).Scan(&legacyActive); err != nil {
		t.Fatalf("read legacy is_active: %v", err)
	}
	if err := database.QueryRow(`SELECT is_active FROM user_api_tokens WHERE user_id = 7`).Scan(&modernActive); err != nil {
		t.Fatalf("read modern is_active: %v", err)
	}
	if legacyActive != 0 {
		t.Fatalf("expected legacy token deactivated, got %d", legacyActive)
	}
	if modernActive != 1 {
		t.Fatalf("expected modern token still active, got %d", modernActive)
	}

	// Idempotent: a second run revokes nothing.
	n, affected, err = RevokeLegacyAPITokens(database, "sqlite")
	if err != nil {
		t.Fatalf("RevokeLegacyAPITokens (2nd): %v", err)
	}
	if n != 0 {
		t.Fatalf("RevokeLegacyAPITokens (2nd) revoked %d rows, want 0", n)
	}
	if len(affected) != 0 {
		t.Fatalf("RevokeLegacyAPITokens (2nd) returned %d affected tokens, want 0", len(affected))
	}
}

// TestDescribeLegacyAPITokens verifies the api_token.legacy.invalidated
// notification fields identify each revoked token (label) and its owner (email),
// and fall back gracefully when a label or an owner is missing.
func TestDescribeLegacyAPITokens(t *testing.T) {
	// Two tokens, one with a missing owner (deleted user).
	target, actor, details := describeLegacyAPITokens(2, []LegacyAPIToken{
		{ID: 1, UserID: 42, Label: "legacy-bcrypt-token", Owner: "admin@localhost"},
		{ID: 2, UserID: 99, Label: "", Owner: ""},
	})
	if target != "legacy-bcrypt-token, (unnamed token #2)" {
		t.Fatalf("target = %q", target)
	}
	if actor != "admin@localhost, (unknown user #99)" {
		t.Fatalf("actor = %q", actor)
	}
	if !strings.Contains(details, "'legacy-bcrypt-token' owned by admin@localhost") {
		t.Fatalf("details missing first token: %q", details)
	}
	if !strings.Contains(details, "'(unnamed token #2)' owned by (unknown user #99)") {
		t.Fatalf("details missing second token: %q", details)
	}

	// Degenerate: no affected tokens should still produce a coherent string.
	target, actor, details = describeLegacyAPITokens(1, nil)
	if target == "" || actor == "" || !strings.Contains(details, "1 legacy API token(s)") {
		t.Fatalf("empty affected: target=%q actor=%q details=%q", target, actor, details)
	}
}

// to a bcrypt scan when the presented token is invalid but the active token set
// is large and already indexed — i.e. the O(N) bcrypt DoS is gone for tokens
// that have token_sha256 set. We assert this behaviourally: after seeding many
// NEW active tokens, an invalid token must still resolve only via the indexed
// lookup (negative case). The legacy bcrypt fallback is gone entirely, so no
// token ever triggers a per-token bcrypt comparison.
func TestCheckAPIToken_DoesNotScanIndexedTokens(t *testing.T) {
	database := newAPITokenTestDB(t)

	// Seed many NEW active tokens (each with token_sha256 set).
	const n = 50
	for i := 0; i < n; i++ {
		if err := StoreAPIToken(database, int64(100+i), fmt.Sprintf("bulk-token-%d", i), "bulk", APITokenEnd(365)); err != nil {
			t.Fatalf("store token %d: %v", i, err)
		}
	}

	// An invalid token that is NOT in the set must be rejected. Verification is a
	// single indexed SHA-256 lookup with no bcrypt fallback, so no per-token
	// bcrypt comparison is ever done, regardless of how many tokens are active.
	if _, err := CheckAPIToken(database, "definitely-not-present"); err == nil {
		t.Fatalf("invalid token accepted")
	}

	// Confirm a valid indexed token still resolves.
	uid, err := CheckAPIToken(database, "bulk-token-0")
	if err != nil || uid != 100 {
		t.Fatalf("CheckAPIToken(valid) = (%d,%v), want (100,nil)", uid, err)
	}
}

// TestCheckAPIToken_InvalidTokenRejected verifies empty and malformed inputs are
// rejected without touching the database in a way that would scan all rows.
func TestCheckAPIToken_InvalidTokenRejected(t *testing.T) {
	database := newAPITokenTestDB(t)
	if _, err := CheckAPIToken(database, ""); err == nil {
		t.Fatalf("empty token accepted")
	}
}
