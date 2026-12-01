package db

import (
	"database/sql"
)

// EnsureSecurityNotificationsSchema creates the security_notifications table on
// already-created databases (CREATE TABLE IF NOT EXISTS in the schema files does
// not create it on databases that predate the table). It is idempotent: every
// step skips when the table or index already exists.
//
// Security notifications are generated from sensitive audit events (identity
// overwrite/collision/merge, denied re-registration, failed login) and can be
// acknowledged by an admin, mirroring the error_groups workflow.
func EnsureSecurityNotificationsSchema(database *sql.DB, driver string) error {
	if driver == "mssql" || driver == "sqlserver" {
		for _, stmt := range []string{
			`IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='security_notifications' AND xtype='U') CREATE TABLE security_notifications (
				id INT IDENTITY(1,1) PRIMARY KEY,
				fingerprint NVARCHAR(64) NOT NULL,
				action NVARCHAR(128) NOT NULL,
				target NVARCHAR(255) NULL,
				actor NVARCHAR(255) NULL,
				severity NVARCHAR(32) NULL,
				details NVARCHAR(MAX) NULL,
				status NVARCHAR(32) NOT NULL DEFAULT 'open',
				occurrence_count INT NOT NULL DEFAULT 1,
				first_seen DATETIME NULL,
				last_seen DATETIME NULL,
				acknowledged_by NVARCHAR(255) NULL,
				acknowledged_at DATETIME NULL,
				created_at DATETIME DEFAULT GETUTCDATE(),
				updated_at DATETIME DEFAULT GETUTCDATE()
			)`,
			`IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_security_notif_status' AND object_id = OBJECT_ID('security_notifications')) CREATE INDEX idx_security_notif_status ON security_notifications(status, last_seen)`,
			`IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_security_notif_fingerprint' AND object_id = OBJECT_ID('security_notifications')) CREATE INDEX idx_security_notif_fingerprint ON security_notifications(fingerprint)`,
		} {
			if _, err := database.Exec(stmt); err != nil {
				return err
			}
		}
		return nil
	}

	// SQLite (default / fallback).
	statements := []string{
		`CREATE TABLE IF NOT EXISTS security_notifications (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			fingerprint TEXT NOT NULL,
			action TEXT NOT NULL,
			target TEXT,
			actor TEXT,
			severity TEXT,
			details TEXT,
			status TEXT DEFAULT 'open',
			occurrence_count INTEGER DEFAULT 1,
			first_seen TIMESTAMP,
			last_seen TIMESTAMP,
			acknowledged_by TEXT,
			acknowledged_at TIMESTAMP,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE INDEX IF NOT EXISTS idx_security_notif_status ON security_notifications(status, last_seen)`,
		`CREATE INDEX IF NOT EXISTS idx_security_notif_fingerprint ON security_notifications(fingerprint)`,
	}
	for _, stmt := range statements {
		if _, err := database.Exec(stmt); err != nil {
			return err
		}
	}
	return nil
}
