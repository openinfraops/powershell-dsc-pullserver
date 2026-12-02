package db

import (
	"database/sql"
	"strings"
)

// EnsureDscSettingsSchema adds the missing columns to the dsc_settings table for
// already-created databases (CREATE TABLE IF NOT EXISTS does not modify existing
// tables). Each addition is idempotent.
func EnsureDscSettingsSchema(database *sql.DB, driver string) error {
	if driver == "mssql" || driver == "sqlserver" {
		_, err := database.Exec(`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'reregistration_mode') ALTER TABLE dsc_settings ADD reregistration_mode NVARCHAR(20) NOT NULL DEFAULT 'deny'`)
		if err != nil {
			return err
		}
		_, err = database.Exec(`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'default_persistent') ALTER TABLE dsc_settings ADD default_persistent BIT NOT NULL DEFAULT 1`)
		if err != nil {
			return err
		}
		_, err = database.Exec(`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'persistent_name_regex') ALTER TABLE dsc_settings ADD persistent_name_regex NVARCHAR(500) NULL`)
		if err != nil {
			return err
		}
		_, err = database.Exec(`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'non_persistent_name_regex') ALTER TABLE dsc_settings ADD non_persistent_name_regex NVARCHAR(500) NULL`)
		if err != nil {
			return err
		}
		_, err = database.Exec(`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'ephemeral_reregistration_mode') ALTER TABLE dsc_settings ADD ephemeral_reregistration_mode NVARCHAR(20) NOT NULL DEFAULT 'allow'`)
		return err
	}
	_, err := database.Exec(`ALTER TABLE dsc_settings ADD COLUMN reregistration_mode TEXT NOT NULL DEFAULT 'deny'`)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
		// Column already present: move on to the next one.
	} else if err != nil {
		return err
	}
	_, err = database.Exec(`ALTER TABLE dsc_settings ADD COLUMN ephemeral_reregistration_mode TEXT NOT NULL DEFAULT 'allow'`)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
		// Column already present: move on to the next one.
	} else if err != nil {
		return err
	}
	_, err = database.Exec(`ALTER TABLE dsc_settings ADD COLUMN default_persistent INTEGER NOT NULL DEFAULT 1`)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
		// Column already present: move on to the next one.
	} else if err != nil {
		return err
	}
	_, err = database.Exec(`ALTER TABLE dsc_settings ADD COLUMN persistent_name_regex TEXT NULL`)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
		// Column already present: move on to the next one.
	} else if err != nil {
		return err
	}
	_, err = database.Exec(`ALTER TABLE dsc_settings ADD COLUMN non_persistent_name_regex TEXT NULL`)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
		return nil
	}
	return err
}
