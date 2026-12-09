-- Migration v1.14.0: bump the stored database version.
--
-- The dsc_infra_info table records the schema/database version that the About
-- page and admin reports read. The base schema files (schema_mssql.sql /
-- schema_sqlite.sql) create the row and set db_version for a fresh database and
-- raise it on every startup for an existing one, so the version is kept in sync
-- without operator action.
--
-- This script is provided for existing deployments that want to materialize the
-- version bump explicitly (the modern base-schema + Ensure*Schema path already
-- applies all schema evolution idempotently at startup, as in 1.13.x). It
-- raises db_version to the 1.14.0 line and records the update time.

IF EXISTS (SELECT 1 FROM dsc_infra_info WHERE id = 1)
    UPDATE dsc_infra_info SET db_version = '1.14.0', updated_at = GETUTCDATE() WHERE id = 1;
ELSE
    INSERT INTO dsc_infra_info (id, web_version, db_version, updated_at) VALUES (1, '1.14.0', '1.14.0', GETUTCDATE());
