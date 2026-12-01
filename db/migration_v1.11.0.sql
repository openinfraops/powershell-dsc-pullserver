-- Migration v1.11.0: security notifications table.
--
-- Stores security events that need review, generated from sensitive audit
-- actions (identity overwrite/collision/merge, denied re-registration, failed
-- login). Mirrors the error_groups workflow: an "open" notification is
-- acknowledged, and a new occurrence of the same incident bumps
-- occurrence_count / last_seen and re-opens it once acknowledged.
--
-- The schema (schema_mssql.sql / schema_sqlite.sql) creates this table via
-- CREATE TABLE; this script is provided for existing deployments that want to
-- materialize it without restarting on the new schema.

IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='security_notifications' AND xtype='U')
CREATE TABLE security_notifications (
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
);
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_security_notif_status' AND object_id = OBJECT_ID('security_notifications'))
    CREATE INDEX idx_security_notif_status ON security_notifications(status, last_seen);
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_security_notif_fingerprint' AND object_id = OBJECT_ID('security_notifications'))
    CREATE INDEX idx_security_notif_fingerprint ON security_notifications(fingerprint);

IF EXISTS (SELECT 1 FROM dsc_infra_info WHERE id = 1)
    UPDATE dsc_infra_info SET db_version = '1.11.0', updated_at = GETUTCDATE() WHERE id = 1;
ELSE
    INSERT INTO dsc_infra_info (id, web_version, db_version, updated_at) VALUES (1, '1.11.0', '1.11.0', GETUTCDATE());
