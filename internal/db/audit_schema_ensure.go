package db

import (
	"database/sql"
	"strings"
)

// EnsureAuditSchema hardens the audit trail on already-created databases
// (CREATE TABLE IF NOT EXISTS does not modify existing tables).
//
// It adds the structured before/after columns to the audit table and creates
// append-only triggers that reject any UPDATE or DELETE of an audit row. This
// gives the trail the integrity properties requested in the #95 audit review:
//   - #7 (structured before/after value): before_value / after_value columns.
//   - #8 (tamper protection): SQLite BEFORE UPDATE/DELETE triggers that
//     RAISE(ABORT), and MSSQL INSTEAD OF UPDATE/DELETE triggers that RAISERROR,
//     making audit rows append-only.
//
// Each step is idempotent: columns/triggers that already exist are skipped.
func EnsureAuditSchema(database *sql.DB, driver string) error {
	if driver == "mssql" || driver == "sqlserver" {
		// Columns (guarded by INFORMATION_SCHEMA so they are only added once).
		for _, stmt := range []string{
			`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'audit' AND COLUMN_NAME = 'before_value') ALTER TABLE audit ADD before_value NVARCHAR(MAX) NULL`,
			`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'audit' AND COLUMN_NAME = 'after_value') ALTER TABLE audit ADD after_value NVARCHAR(MAX) NULL`,
		} {
			if _, err := database.Exec(stmt); err != nil {
				return err
			}
		}

		// Append-only triggers. CREATE TRIGGER must be the only statement in a
		// batch, so we wrap it in EXEC(...). The trigger is INSTEAD OF: it
		// replaces the UPDATE/DELETE with a RAISERROR, aborting the operation.
		for _, stmt := range []string{
			`IF NOT EXISTS (SELECT * FROM sys.triggers WHERE name = 'audit_no_update') EXEC('CREATE TRIGGER audit_no_update ON audit INSTEAD OF UPDATE AS RAISERROR(''audit rows are immutable'', 16, 1)')`,
			`IF NOT EXISTS (SELECT * FROM sys.triggers WHERE name = 'audit_no_delete') EXEC('CREATE TRIGGER audit_no_delete ON audit INSTEAD OF DELETE AS RAISERROR(''audit rows are immutable'', 16, 1)')`,
		} {
			if _, err := database.Exec(stmt); err != nil {
				return err
			}
		}
		return nil
	}

	// SQLite (default / fallback).
	statements := []string{
		`ALTER TABLE audit ADD COLUMN before_value TEXT`,
		`ALTER TABLE audit ADD COLUMN after_value TEXT`,
	}
	for _, stmt := range statements {
		if _, err := database.Exec(stmt); err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
				continue
			}
			return err
		}
	}

	// Append-only triggers (SQLite supports IF NOT EXISTS on CREATE TRIGGER).
	triggerStatements := []string{
		`CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'audit rows are immutable'); END`,
		`CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'audit rows are immutable'); END`,
	}
	for _, stmt := range triggerStatements {
		if _, err := database.Exec(stmt); err != nil {
			return err
		}
	}
	return nil
}
