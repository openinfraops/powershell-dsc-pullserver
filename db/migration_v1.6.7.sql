-- Migration v1.6.7: dsc_settings table (DSC settings stored in the database) + bump db_version.
--
-- The dsc_settings table is single-row (id=1) and stores the DSC certificate
-- renewal configuration (see doc/dscpull/security.md). The schema
-- (schema_mssql.sql) creates it via CREATE TABLE IF NOT EXISTS at startup; this
-- script is provided for existing deployments that want to materialize the
-- table (and update dsc_infra_info.db_version) without restarting on the
-- new schema.

IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='dsc_settings' AND xtype='U')
CREATE TABLE dsc_settings (
    id INT PRIMARY KEY CHECK (id = 1),
    certificate_rotation_enabled BIT NOT NULL DEFAULT 0,
    certificate_renewal_days INT NOT NULL DEFAULT 30,
    legacy_imported BIT NOT NULL DEFAULT 0,
    updated_at DATETIME NOT NULL DEFAULT GETUTCDATE()
);
IF NOT EXISTS (SELECT 1 FROM dsc_settings WHERE id = 1)
    INSERT INTO dsc_settings (id, certificate_rotation_enabled, certificate_renewal_days, legacy_imported) VALUES (1, 0, 30, 1);

IF EXISTS (SELECT 1 FROM dsc_infra_info WHERE id = 1)
    UPDATE dsc_infra_info SET db_version = '1.6.7', updated_at = GETDATE() WHERE id = 1;
ELSE
    INSERT INTO dsc_infra_info (id, web_version, db_version, updated_at) VALUES (1, '1.6.7', '1.6.7', GETDATE());
