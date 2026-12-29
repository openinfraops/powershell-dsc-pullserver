-- ============================================================================
-- 2.0.1 migration: version stamp only, the schema does not change.
-- ----------------------------------------------------------------------------
-- The migrations of 2.0.0 are published: their checksum is recorded in every
-- database, so they cannot be edited to carry the new version.
-- ============================================================================

-- Every migration stamps the recorded schema version (read by the "About" page);
-- the release workflow requires it from the highest-numbered one.
UPDATE dsc_infra_info SET db_version = '2.0.1', updated_at = CURRENT_TIMESTAMP WHERE id = 1;
