package db

import (
	"strings"
	"testing"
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
