-- Migration v1.7.2: nullable certificate_public_key / certificate_key_algorithm columns
-- on the agents table + bump db_version.
--
-- These columns are captured from the node's mTLS client certificate (at
-- registration / re-registration) or from the body of the CertificateRotation
-- message (new certificate). They are not yet consumed: reserved for future
-- per-node secret encryption (asymmetric encryption with the node's mTLS
-- certificate public key). See doc/dscpull/security.md.
--
-- The schema (schema_mssql.sql) creates these columns via CREATE TABLE; this script
-- is provided for existing deployments that want to materialize the columns
-- without restarting on the new schema.

IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'agents' AND COLUMN_NAME = 'certificate_public_key')
    ALTER TABLE agents ADD certificate_public_key NVARCHAR(MAX) NULL;
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'agents' AND COLUMN_NAME = 'certificate_key_algorithm')
    ALTER TABLE agents ADD certificate_key_algorithm NVARCHAR(16) NULL;

IF EXISTS (SELECT 1 FROM dsc_infra_info WHERE id = 1)
    UPDATE dsc_infra_info SET db_version = '1.7.2', updated_at = GETDATE() WHERE id = 1;
ELSE
    INSERT INTO dsc_infra_info (id, web_version, db_version, updated_at) VALUES (1, '1.7.2', '1.7.2', GETDATE());
