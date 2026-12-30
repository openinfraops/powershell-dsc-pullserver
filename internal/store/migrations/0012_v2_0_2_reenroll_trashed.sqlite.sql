-- ============================================================================
-- 2.0.2 migration: a node in the trash that is pre-enrolled again (off by default).
-- ----------------------------------------------------------------------------
-- dsc_settings.reenroll_trashed_nodes: 1 = such a node registers again with the tags of
-- its new pre-enrolment, 0 = it is refused (#138).
-- ============================================================================
ALTER TABLE dsc_settings ADD COLUMN reenroll_trashed_nodes INTEGER NOT NULL DEFAULT 0;

-- Every migration stamps the recorded schema version (read by the "About" page);
-- the release workflow requires it from the highest-numbered one.
UPDATE dsc_infra_info SET db_version = '2.0.2', updated_at = CURRENT_TIMESTAMP WHERE id = 1;
