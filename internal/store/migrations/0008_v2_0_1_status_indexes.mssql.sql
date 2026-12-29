-- ============================================================================
-- 2.0.1 migration: indexes for the deployment status.
-- ----------------------------------------------------------------------------
-- SQL Server variant. See the SQLite header comment for the full rationale.
-- idx_cfgmodel_versions is for SQLite only: SQL Server stores a large MOF outside
-- of the row.
-- ============================================================================
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_reports_agent_applied' AND object_id = OBJECT_ID('reports'))
    CREATE INDEX idx_reports_agent_applied ON reports(agent_id, mof_applied, id);
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_reports_agent_created' AND object_id = OBJECT_ID('reports'))
    CREATE INDEX idx_reports_agent_created ON reports(agent_id, created_at);
IF EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_reports_agent_id' AND object_id = OBJECT_ID('reports'))
    DROP INDEX idx_reports_agent_id ON reports;
GO

-- Every migration stamps the recorded schema version (read by the "About" page);
-- the release workflow requires it from the highest-numbered one.
UPDATE dsc_infra_info SET db_version = '2.0.1', updated_at = GETUTCDATE() WHERE id = 1;
GO
