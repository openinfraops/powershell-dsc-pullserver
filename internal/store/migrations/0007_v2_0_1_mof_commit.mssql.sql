-- ============================================================================
-- 2.0.1 migration: source commit of each MOF.
-- ----------------------------------------------------------------------------
-- SQL Server variant. See the SQLite header comment for the full rationale.
-- ============================================================================
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'configuration_model' AND COLUMN_NAME = 'source_commit')
    ALTER TABLE configuration_model ADD source_commit NVARCHAR(64) NULL;
GO

-- Every migration stamps the recorded schema version (read by the "About" page);
-- the release workflow requires it from the highest-numbered one.
UPDATE dsc_infra_info SET db_version = '2.0.1', updated_at = GETUTCDATE() WHERE id = 1;
GO
