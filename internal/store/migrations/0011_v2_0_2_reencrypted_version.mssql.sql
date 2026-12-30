-- ============================================================================
-- 2.0.2 migration: version that a node runs, encrypted for its new certificate.
-- ----------------------------------------------------------------------------
-- SQL Server variant. See the SQLite header comment for the full rationale.
-- ============================================================================
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'agents' AND COLUMN_NAME = 'reencrypted_checksum')
    ALTER TABLE agents ADD reencrypted_checksum NVARCHAR(128) NULL;
GO
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'agents' AND COLUMN_NAME = 'reencrypted_from')
    ALTER TABLE agents ADD reencrypted_from NVARCHAR(128) NULL;
GO
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'agents' AND COLUMN_NAME = 'reencrypted_thumbprint')
    ALTER TABLE agents ADD reencrypted_thumbprint NVARCHAR(128) NULL;
GO

-- Every migration stamps the recorded schema version (read by the "About" page);
-- the release workflow requires it from the highest-numbered one.
UPDATE dsc_infra_info SET db_version = '2.0.2', updated_at = GETUTCDATE() WHERE id = 1;
GO
