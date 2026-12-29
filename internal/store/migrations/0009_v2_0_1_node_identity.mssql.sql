-- ============================================================================
-- 2.0.1 migration: identity of a node that never changes.
-- ----------------------------------------------------------------------------
-- SQL Server variant. See the SQLite header comment for the full rationale. The
-- default is computed for each row, the existing ones included.
-- ============================================================================
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'agents' AND COLUMN_NAME = 'internal_dsc_id')
    ALTER TABLE agents ADD internal_dsc_id NVARCHAR(36) NOT NULL CONSTRAINT df_agents_internal_dsc_id DEFAULT LOWER(CONVERT(NVARCHAR(36), NEWID()));
GO

-- Every migration stamps the recorded schema version (read by the "About" page);
-- the release workflow requires it from the highest-numbered one.
UPDATE dsc_infra_info SET db_version = '2.0.1', updated_at = GETUTCDATE() WHERE id = 1;
GO
