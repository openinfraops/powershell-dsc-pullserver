-- ============================================================================
-- 2.0.0-rc5 migration: nodes covered by a manual promotion approval.
-- ----------------------------------------------------------------------------
-- SQL Server variant. See the SQLite header comment for the full rationale.
-- ============================================================================
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'group_gate' AND COLUMN_NAME = 'approved_members')
    ALTER TABLE group_gate ADD approved_members NVARCHAR(MAX) NULL;
GO

-- Every migration stamps the recorded schema version (read by the "About" page);
-- the release workflow requires it from the highest-numbered one.
UPDATE dsc_infra_info SET db_version = '2.0.0', updated_at = GETUTCDATE() WHERE id = 1;
GO
