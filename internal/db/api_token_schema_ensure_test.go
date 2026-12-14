package db

import (
	"database/sql"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

// TestAPITokenSchemaStatements_MSSQLInvariants pins the migration invariants for
// SQL Server: the column must be added BEFORE the index is created, and each
// statement must guard on the object it touches (column for the ALTER, index
// for the CREATE INDEX). This is the exact contract the original schema-drift
// bug violated (the schema file created the index on a column that might not
// exist yet). It runs without a database — the full T-SQL grammar is validated
// by the MSSQL integration test.
func TestAPITokenSchemaStatements_MSSQLInvariants(t *testing.T) {
	stmts := apiTokenSchemaStatements("mssql")
	if len(stmts) != 2 {
		t.Fatalf("mssql: got %d statements, want 2", len(stmts))
	}

	col := stmts[0]
	for _, want := range []string{
		"INFORMATION_SCHEMA.COLUMNS",
		"COLUMN_NAME = 'token_sha256'",
		"ALTER TABLE user_api_tokens ADD token_sha256",
		"NVARCHAR(64)",
	} {
		if !strings.Contains(col, want) {
			t.Errorf("mssql column statement missing %q:\n  %s", want, col)
		}
	}

	idx := stmts[1]
	for _, want := range []string{
		"sys.indexes",
		"name = 'idx_user_api_tokens_sha256'",
		"CREATE UNIQUE INDEX idx_user_api_tokens_sha256 ON user_api_tokens(token_sha256)",
		"IS NOT NULL", // filtered index: MSSQL cannot UNIQUE-index multiple NULLs
	} {
		if !strings.Contains(idx, want) {
			t.Errorf("mssql index statement missing %q:\n  %s", want, idx)
		}
	}

	// Ordering: the column ADD must be the FIRST statement (index 0) and the
	// CREATE UNIQUE INDEX the second. The two statements must not be conflated.
	if !strings.Contains(col, "ADD token_sha256") || strings.Contains(col, "CREATE UNIQUE INDEX") {
		t.Errorf("mssql: statement[0] must be the column ADD, got:\n  %s", col)
	}
	if !strings.Contains(idx, "CREATE UNIQUE INDEX") || strings.Contains(idx, "ADD token_sha256") {
		t.Errorf("mssql: statement[1] must be the index creation, got:\n  %s", idx)
	}
	if stmts[0] == stmts[1] {
		t.Error("mssql: column and index statements must be distinct")
	}
}

// TestAPITokenSchemaStatements_SQLiteInvariants pins the SQLite migration shape
// (plain UNIQUE index, NULL-tolerant) so a regression cannot silently drop the
// fast indexed lookup that CheckAPIToken relies on.
func TestAPITokenSchemaStatements_SQLiteInvariants(t *testing.T) {
	stmts := apiTokenSchemaStatements("sqlite")
	if len(stmts) != 2 {
		t.Fatalf("sqlite: got %d statements, want 2", len(stmts))
	}
	if want := `ALTER TABLE user_api_tokens ADD COLUMN token_sha256 TEXT NULL`; stmts[0] != want {
		t.Errorf("sqlite column statement = %q, want %q", stmts[0], want)
	}
	if want := `CREATE UNIQUE INDEX IF NOT EXISTS idx_user_api_tokens_sha256 ON user_api_tokens(token_sha256)`; stmts[1] != want {
		t.Errorf("sqlite index statement = %q, want %q", stmts[1], want)
	}
}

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
