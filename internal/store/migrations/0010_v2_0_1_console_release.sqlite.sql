-- ============================================================================
-- 2.0.1 migration: release the rings from the console only (off by default).
-- ----------------------------------------------------------------------------
-- dsc_settings.rollout_console_only: 1 = an API token cannot release a ring.
-- ============================================================================
ALTER TABLE dsc_settings ADD COLUMN rollout_console_only INTEGER NOT NULL DEFAULT 0;

-- Every migration stamps the recorded schema version (read by the "About" page);
-- the release workflow requires it from the highest-numbered one.
UPDATE dsc_infra_info SET db_version = '2.0.1', updated_at = CURRENT_TIMESTAMP WHERE id = 1;
