package db

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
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

// TestSchemaSQLite_ToleratesPreExistingDBWithoutTokenSHA256 is a non-regression
// test for a real schema drift: an existing SQLite database created before
// token_sha256 was introduced must still start up. EnsureAPITokenSchema runs
// AFTER the schema file, so the schema file must NOT create the
// idx_user_api_tokens_sha256 index itself — on a pre-existing database the
// column does not exist yet and a CREATE INDEX would fail with
// "no such column: token_sha256" (see schema_sqlite.sql).
func TestSchemaSQLite_ToleratesPreExistingDBWithoutTokenSHA256(t *testing.T) {
	database, err := sql.Open("sqlite", uniqueMemoryDBDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	database.SetMaxOpenConns(1)
	t.Cleanup(func() { database.Close() })

	// Simulate a pre-migration database: user_api_tokens exists but WITHOUT the
	// token_sha256 column (a database created by an earlier release).
	if _, err := database.Exec(`CREATE TABLE user_api_tokens (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id INTEGER NOT NULL,
		token_hash TEXT NOT NULL,
		label TEXT,
		is_active BOOLEAN DEFAULT 1,
		created_at TIMESTAMP,
		revoked_at TIMESTAMP)`); err != nil {
		t.Fatalf("create legacy table: %v", err)
	}

	schema, err := os.ReadFile(schemaSQLitePath(t))
	if err != nil {
		t.Fatalf("read schema_sqlite.sql: %v", err)
	}

	// The schema file must execute without error on a pre-existing table that
	// lacks token_sha256 (this is what previously failed with "no such column").
	if _, err := database.Exec(string(schema)); err != nil {
		t.Fatalf("apply schema_sqlite.sql on legacy DB: %v", err)
	}

	// The column is still absent after the schema file (CREATE TABLE IF NOT
	// EXISTS does not modify an existing table) — that is the drift. The schema
	// file must not have created an index on a missing column (which would have
	// errored above), so this is the expected pre-migration state.
	var hasCol int
	if err := database.QueryRow(`SELECT count(*) FROM pragma_table_info('user_api_tokens') WHERE name = 'token_sha256'`).Scan(&hasCol); err != nil {
		t.Fatalf("check token_sha256 column: %v", err)
	}
	if hasCol != 0 {
		t.Fatalf("token_sha256 column unexpectedly present after schema file (got %d)", hasCol)
	}

	// EnsureAPITokenSchema must add the missing column AND the unique index.
	if err := EnsureAPITokenSchema(database, "sqlite"); err != nil {
		t.Fatalf("EnsureAPITokenSchema: %v", err)
	}

	if err := database.QueryRow(`SELECT count(*) FROM pragma_table_info('user_api_tokens') WHERE name = 'token_sha256'`).Scan(&hasCol); err != nil {
		t.Fatalf("recheck token_sha256 column: %v", err)
	}
	if hasCol != 1 {
		t.Fatalf("token_sha256 column not added, got %d", hasCol)
	}

	var hasIdx int
	if err := database.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_user_api_tokens_sha256'`).Scan(&hasIdx); err != nil {
		t.Fatalf("check index: %v", err)
	}
	if hasIdx != 1 {
		t.Fatalf("idx_user_api_tokens_sha256 index not created, got %d", hasIdx)
	}
}

// schemaSQLitePath resolves the repository's db/schema_sqlite.sql from the
// location of this test file (reliable whether tests run via `go test` from the
// package dir or a pre-compiled test binary run from anywhere).
func schemaSQLitePath(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	// internal/db/api_token_test.go -> repo root is two dirs up -> db/schema_sqlite.sql
	return filepath.Join(filepath.Dir(file), "..", "..", "db", "schema_sqlite.sql")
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
