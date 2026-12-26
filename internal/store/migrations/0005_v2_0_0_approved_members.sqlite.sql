-- ============================================================================
-- 2.0.0-rc5 migration: nodes covered by a manual promotion approval.
-- ----------------------------------------------------------------------------
-- An approval was tied to the version of the ring, which changes as soon as a node
-- joins or leaves. The nodes and their configurations are now recorded with it, so it
-- is kept while none of the approved nodes gets another configuration.
--   NULL : approved before this migration; recorded at the next evaluation
-- ============================================================================
ALTER TABLE group_gate ADD COLUMN approved_members TEXT NULL;

-- Every migration stamps the recorded schema version (read by the "About" page);
-- the release workflow requires it from the highest-numbered one.
UPDATE dsc_infra_info SET db_version = '2.0.0', updated_at = CURRENT_TIMESTAMP WHERE id = 1;
