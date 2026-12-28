-- ============================================================================
-- 2.0.1 migration: source commit of each MOF.
-- ----------------------------------------------------------------------------
-- configuration_model: commit of the configuration repository that the MOF was
-- compiled from. It cannot be found again for the MOFs that already exist: it is
-- filled in when a compilation gives the same MOF.
--   NULL : sent by hand, or not known
-- ============================================================================
ALTER TABLE configuration_model ADD COLUMN source_commit TEXT NULL;

-- Every migration stamps the recorded schema version (read by the "About" page);
-- the release workflow requires it from the highest-numbered one.
UPDATE dsc_infra_info SET db_version = '2.0.1', updated_at = CURRENT_TIMESTAMP WHERE id = 1;
