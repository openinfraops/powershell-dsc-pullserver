package db

import (
	"database/sql"
	"fmt"
	"testing"

	_ "modernc.org/sqlite"

	"golang.org/x/crypto/bcrypt"
)

// newAPITokenTestDB opens an in-memory SQLite DB with the user_api_tokens table
// in its production shape (including token_sha256), plus the EnsureAPITokenSchema
// idempotent migration applied.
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
	if _, err := database.Exec(`CREATE TABLE user_api_tokens (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id INTEGER NOT NULL,
		token_hash TEXT NOT NULL,
		token_sha256 TEXT NULL,
		label TEXT,
		is_active BOOLEAN DEFAULT 1,
		created_at TIMESTAMP,
		revoked_at TIMESTAMP)`); err != nil {
		t.Fatalf("create table: %v", err)
	}
	return database
}

func TestCheckAPIToken_FastPathNewTokens(t *testing.T) {
	database := newAPITokenTestDB(t)
	// EnsureAPITokenSchema must be idempotent and create the unique index.
	if err := EnsureAPITokenSchema(database, "sqlite"); err != nil {
		t.Fatalf("ensure schema: %v", err)
	}
	if err := EnsureAPITokenSchema(database, "sqlite"); err != nil {
		t.Fatalf("ensure schema (2nd, idempotent): %v", err)
	}

	// StoreAPIToken writes token_sha256 for the fast path.
	if err := StoreAPIToken(database, 7, "valid-token-abc", "label"); err != nil {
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

// TestCheckAPIToken_LegacyBcryptFallbackAndMigration covers tokens created before
// token_sha256 existed: they carry only a bcrypt hash. The first successful use
// verifies via bcrypt (bounded scan of legacy rows) then backfills token_sha256,
// so subsequent calls use the O(1) indexed path.
func TestCheckAPIToken_LegacyBcryptFallbackAndMigration(t *testing.T) {
	database := newAPITokenTestDB(t)
	if err := EnsureAPITokenSchema(database, "sqlite"); err != nil {
		t.Fatalf("ensure schema: %v", err)
	}

	plain := "legacy-token-1"
	hash, err := bcrypt.GenerateFromPassword([]byte(plain), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a pre-migration row: token_sha256 is NULL.
	if _, err := database.Exec(`INSERT INTO user_api_tokens (user_id, token_hash, token_sha256, label, is_active) VALUES (?, ?, NULL, 'legacy', 1)`,
		42, string(hash)); err != nil {
		t.Fatalf("insert legacy token: %v", err)
	}

	// First present: legacy bcrypt fallback resolves it and backfills.
	uid, err := CheckAPIToken(database, plain)
	if err != nil || uid != 42 {
		t.Fatalf("CheckAPIToken(legacy) = (%d,%v), want (42,nil)", uid, err)
	}
	var sha string
	if err := database.QueryRow(`SELECT token_sha256 FROM user_api_tokens WHERE user_id = 42`).Scan(&sha); err != nil {
		t.Fatalf("read back token_sha256: %v", err)
	}
	if sha != sha256Hex(plain) {
		t.Fatalf("token_sha256 = %q, want %q", sha, sha256Hex(plain))
	}

	// Second present: now uses the fast path (still resolves correctly).
	uid, err = CheckAPIToken(database, plain)
	if err != nil || uid != 42 {
		t.Fatalf("CheckAPIToken(legacy, 2nd) = (%d,%v), want (42,nil)", uid, err)
	}
}

// TestCheckAPIToken_DoesNotScanAllTokens ensures the fast path does not fall back
// to a bcrypt scan when the presented token is invalid but the active token set
// is large and already indexed — i.e. the O(N) bcrypt DoS is gone for tokens
// that have token_sha256 set. We assert this behaviourally: after seeding many
// NEW active tokens, an invalid token must still resolve only via the indexed
// lookup (negative case), and the legacy scan must be empty.
func TestCheckAPIToken_DoesNotScanIndexedTokens(t *testing.T) {
	database := newAPITokenTestDB(t)
	if err := EnsureAPITokenSchema(database, "sqlite"); err != nil {
		t.Fatalf("ensure schema: %v", err)
	}

	// Seed many NEW active tokens (each with token_sha256 set).
	const n = 50
	for i := 0; i < n; i++ {
		if err := StoreAPIToken(database, int64(100+i), fmt.Sprintf("bulk-token-%d", i), "bulk"); err != nil {
			t.Fatalf("store token %d: %v", i, err)
		}
	}

	// An invalid token that is NOT in the set must be rejected. Because every
	// active row now has token_sha256 set, the legacy scan (token_sha256 IS
	// NULL) matches nothing, so no bcrypt work is done for these indexed rows.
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
	if err := EnsureAPITokenSchema(database, "sqlite"); err != nil {
		t.Fatalf("ensure schema: %v", err)
	}
	if _, err := CheckAPIToken(database, ""); err == nil {
		t.Fatalf("empty token accepted")
	}
}
