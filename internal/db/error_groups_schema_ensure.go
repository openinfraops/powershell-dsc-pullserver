package db

import (
	"database/sql"
	"strings"
)

// EnsureErrorGroupsSchema adds the archived column to the error_groups table for
// already-created databases (CREATE TABLE IF NOT EXISTS does not modify existing
// tables). It backs the "Archived Errors" view on the /web/errors page. Each
// addition is idempotent.
func EnsureErrorGroupsSchema(database *sql.DB, driver string) error {
	if driver == "mssql" || driver == "sqlserver" {
		_, err := database.Exec(`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'error_groups' AND COLUMN_NAME = 'archived') ALTER TABLE error_groups ADD archived BIT NOT NULL DEFAULT 0`)
		return err
	}
	_, err := database.Exec(`ALTER TABLE error_groups ADD COLUMN archived INTEGER NOT NULL DEFAULT 0`)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
		// Column already present: nothing to do.
		return nil
	}
	return err
}
