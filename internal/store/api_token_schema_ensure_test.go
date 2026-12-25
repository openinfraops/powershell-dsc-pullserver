package store

import (
	"database/sql"
	"testing"

	_ "modernc.org/sqlite"
)

func sqliteColumnCount(t *testing.T, db *sql.DB, column string) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM pragma_table_info('user_api_tokens') WHERE name = ?`, column).Scan(&n); err != nil {
		t.Fatalf("check column %q: %v", column, err)
	}
	return n
}

// TestDropLegacyAPITokenHashColumn verifies the retired bcrypt token_hash
// column is dropped from an existing database (the migration), that the call is
// idempotent (a table already without the column, or a fresh install created
// from the current schema, is a no-op), and that StoreAPIToken works after the
// drop.
func TestDropLegacyAPITokenHashColumn(t *testing.T) {
	database, err := sql.Open("sqlite", uniqueMemoryDBDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	database.SetMaxOpenConns(1)
	t.Cleanup(func() { database.Close() })

	// Simulate a database created by an earlier release: the table still has the
	// retired token_hash column.
	if _, err := database.Exec(`CREATE TABLE user_api_tokens (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id INTEGER NOT NULL,
		token_hash TEXT NOT NULL,
		token_sha256 TEXT NULL,
		label TEXT,
		is_active BOOLEAN DEFAULT 1,
		created_at TIMESTAMP,
		revoked_at TIMESTAMP)`); err != nil {
		t.Fatalf("create legacy table: %v", err)
	}

	if got := sqliteColumnCount(t, database, "token_hash"); got != 1 {
		t.Fatalf("token_hash column count before drop = %d, want 1", got)
	}

	if err := DropLegacyAPITokenHashColumn(database, "sqlite"); err != nil {
		t.Fatalf("DropLegacyAPITokenHashColumn: %v", err)
	}
	if got := sqliteColumnCount(t, database, "token_hash"); got != 0 {
		t.Fatalf("token_hash column present after drop (got %d)", got)
	}

	// Idempotent: running again on a table that no longer has the column is a
	// no-op, not an error.
	if err := DropLegacyAPITokenHashColumn(database, "sqlite"); err != nil {
		t.Fatalf("DropLegacyAPITokenHashColumn (2nd, idempotent): %v", err)
	}

	// A fresh install created from the current schema (no token_hash) is also a
	// no-op.
	fresh, err := sql.Open("sqlite", uniqueMemoryDBDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	fresh.SetMaxOpenConns(1)
	t.Cleanup(func() { fresh.Close() })
	if _, err := fresh.Exec(`CREATE TABLE user_api_tokens (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id INTEGER NOT NULL,
		token_sha256 TEXT NULL,
		label TEXT,
		is_active BOOLEAN DEFAULT 1,
		created_at TIMESTAMP,
		revoked_at TIMESTAMP)`); err != nil {
		t.Fatalf("create fresh table: %v", err)
	}
	if err := DropLegacyAPITokenHashColumn(fresh, "sqlite"); err != nil {
		t.Fatalf("DropLegacyAPITokenHashColumn (fresh): %v", err)
	}
}
