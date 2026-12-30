-- ============================================================================
-- 2.0.2 migration: a node in the trash that is pre-enrolled again (off by default).
-- ----------------------------------------------------------------------------
-- SQL Server variant. See the SQLite header comment for the full rationale.
-- ============================================================================
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'reenroll_trashed_nodes')
    ALTER TABLE dsc_settings ADD reenroll_trashed_nodes BIT NOT NULL DEFAULT 0;
GO

-- Every migration stamps the recorded schema version (read by the "About" page);
-- the release workflow requires it from the highest-numbered one.
UPDATE dsc_infra_info SET db_version = '2.0.2', updated_at = GETUTCDATE() WHERE id = 1;
GO
