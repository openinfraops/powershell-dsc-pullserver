-- Migration v1.15.1: bump the stored database version.
--
-- The dsc_infra_info table records the schema/database version that the About
-- page and admin reports read. The base schema files (schema_mssql.sql /
-- schema_sqlite.sql) create the row and set db_version for a fresh database and
-- raise it on every startup for an existing one, so the version is kept in sync
-- without operator action. This migration lets an operator bump db_version on an
-- existing database (e.g. a MSSQL deployment) so the upgrade of the binary is
-- verifiable (db_version == the release version).

IF EXISTS (SELECT 1 FROM dsc_infra_info WHERE id = 1)
    UPDATE dsc_infra_info SET db_version = '1.15.1', updated_at = GETUTCDATE() WHERE id = 1;
ELSE
    INSERT INTO dsc_infra_info (id, web_version, db_version, updated_at) VALUES (1, '1.15.1', '1.15.1', GETUTCDATE());
