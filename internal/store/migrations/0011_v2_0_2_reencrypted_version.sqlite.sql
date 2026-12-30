-- ============================================================================
-- 2.0.2 migration: version that a node runs, encrypted for its new certificate.
-- ----------------------------------------------------------------------------
-- When the certificate of a node changes while its ring is closed, the node gets the
-- version that it runs, encrypted again (#118):
--   reencrypted_checksum: this MOF, an old version in configuration_model;
--   reencrypted_from: the MOF that the node ran when it was compiled;
--   reencrypted_thumbprint: the certificate that it is encrypted for.
-- ============================================================================
ALTER TABLE agents ADD COLUMN reencrypted_checksum TEXT NULL;
ALTER TABLE agents ADD COLUMN reencrypted_from TEXT NULL;
ALTER TABLE agents ADD COLUMN reencrypted_thumbprint TEXT NULL;

-- Every migration stamps the recorded schema version (read by the "About" page);
-- the release workflow requires it from the highest-numbered one.
UPDATE dsc_infra_info SET db_version = '2.0.2', updated_at = CURRENT_TIMESTAMP WHERE id = 1;
