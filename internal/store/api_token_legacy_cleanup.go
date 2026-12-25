package store

import (
	"database/sql"
	"strings"
)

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
	if IsMSSQL(driver) {
		return []string{
			`IF EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'user_api_tokens' AND COLUMN_NAME = 'token_hash') ALTER TABLE user_api_tokens DROP COLUMN token_hash`,
		}
	}
	return []string{
		`ALTER TABLE user_api_tokens DROP COLUMN token_hash`,
	}
}
