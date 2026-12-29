-- ============================================================================
-- 2.0.1 migration: indexes for the deployment status.
-- ----------------------------------------------------------------------------
-- The status of the nodes needs the last report of each one, and read all the
-- reports to find it. The two new indexes start with agent_id, so they replace
-- idx_reports_agent_id: a third index would only slow down the reports.
--
-- SQLite keeps the MOF in the row, before the checksum: reading the checksum of
-- every version read every MOF. idx_cfgmodel_versions holds what the status needs.
-- ============================================================================
CREATE INDEX IF NOT EXISTS idx_reports_agent_applied ON reports(agent_id, mof_applied, id);
CREATE INDEX IF NOT EXISTS idx_reports_agent_created ON reports(agent_id, created_at);
DROP INDEX IF EXISTS idx_reports_agent_id;
CREATE INDEX IF NOT EXISTS idx_cfgmodel_versions ON configuration_model(name, original_name, mof_sha256, source_commit, upload_date);

-- Every migration stamps the recorded schema version (read by the "About" page);
-- the release workflow requires it from the highest-numbered one.
UPDATE dsc_infra_info SET db_version = '2.0.1', updated_at = CURRENT_TIMESTAMP WHERE id = 1;
