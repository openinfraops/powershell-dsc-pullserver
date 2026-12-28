-- ============================================================================
-- 2.0.1 migration: version stamp only, the schema does not change.
-- ----------------------------------------------------------------------------
-- SQL Server variant. See the SQLite header comment for the full rationale.
-- ============================================================================

-- Every migration stamps the recorded schema version (read by the "About" page);
-- the release workflow requires it from the highest-numbered one.
UPDATE dsc_infra_info SET db_version = '2.0.1', updated_at = GETUTCDATE() WHERE id = 1;
GO
