package db

import (
	"database/sql"
	"strings"
)

// EnsureAPITokenSchema adds the token_sha256 column (and its unique index) to
// the user_api_tokens table for already-created databases. CREATE TABLE IF NOT
// EXISTS does not modify existing tables, so this backfills the fast, indexed
// SHA-256 lookup that CheckAPIToken relies on to avoid the O(N) bcrypt scan
// (CPU-exhaustion DoS via unauthenticated token attempts). Each addition is
// idempotent: the error is ignored if the column/index already exists.
//
// Existing rows keep a NULL token_sha256 until their first successful
// verification, at which point CheckAPIToken backfills it (lazy migration).
func EnsureAPITokenSchema(database *sql.DB, driver string) error {
	statements := apiTokenSchemaStatements(driver)
	for _, stmt := range statements {
		if _, err := database.Exec(stmt); err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
				continue
			}
			return err
		}
	}
	return nil
}

// apiTokenSchemaStatements returns the ordered, idempotent migration statements
// used to add the token_sha256 column (and its unique index) to user_api_tokens.
//
// Splitting the statement list out of EnsureAPITokenSchema exposes the migration
// invariants — column added BEFORE the index, each guarded on its own object,
// and a filtered (non-NULL) index for SQL Server — so they can be unit-tested
// without a live database. The exact T-SQL grammar still requires a real SQL
// Server to validate (see the MSSQL integration test), but a regression in the
// guard/ordering (the original schema-drift bug) is caught here for free.
func apiTokenSchemaStatements(driver string) []string {
	if driver == "mssql" || driver == "sqlserver" {
		return []string{
			`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'user_api_tokens' AND COLUMN_NAME = 'token_sha256') ALTER TABLE user_api_tokens ADD token_sha256 NVARCHAR(64) NULL`,
			`IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_user_api_tokens_sha256' AND object_id = OBJECT_ID('user_api_tokens')) CREATE UNIQUE INDEX idx_user_api_tokens_sha256 ON user_api_tokens(token_sha256) WHERE token_sha256 IS NOT NULL`,
		}
	}

	// SQLite (default / fallback). A plain UNIQUE index allows multiple NULLs, so
	// no filtered index is needed; the ALTER swallows "duplicate column name".
	return []string{
		`ALTER TABLE user_api_tokens ADD COLUMN token_sha256 TEXT NULL`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_user_api_tokens_sha256 ON user_api_tokens(token_sha256)`,
	}
}

// DropLegacyAPITokenHashColumn removes the retired bcrypt token_hash column from
// user_api_tokens on an existing database. The bcrypt verification path was
// replaced by the indexed SHA-256 lookup (token_sha256) and token_hash is never
// read, so keeping it is dead weight (and it was only populated to satisfy the
// NOT NULL constraint). The statement is idempotent: it is a no-op on a database
// that already dropped the column, or on a fresh install created from the
// current schema (which no longer defines token_hash).
func DropLegacyAPITokenHashColumn(database *sql.DB, driver string) error {
	for _, stmt := range apiTokenDropHashStatements(driver) {
		if _, err := database.Exec(stmt); err != nil {
			// The column may already be gone (idempotent startup) or absent on a
			// fresh database created from the current schema.
			lower := strings.ToLower(err.Error())
			if strings.Contains(lower, "no such column") || strings.Contains(lower, "invalid column name") || strings.Contains(lower, "duplicate column name") {
				continue
			}
			return err
		}
	}
	return nil
}

// apiTokenDropHashStatements returns the idempotent statement(s) that remove the
// retired bcrypt token_hash column from user_api_tokens, per driver.
func apiTokenDropHashStatements(driver string) []string {
	if driver == "mssql" || driver == "sqlserver" {
		return []string{
			`IF EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'user_api_tokens' AND COLUMN_NAME = 'token_hash') ALTER TABLE user_api_tokens DROP COLUMN token_hash`,
		}
	}
	return []string{
		`ALTER TABLE user_api_tokens DROP COLUMN token_hash`,
	}
}
