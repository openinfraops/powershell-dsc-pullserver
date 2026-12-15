-- Migration v1.17.0: add per-node maintenance state.
--
-- A node in maintenance keeps its currently applied configuration but is never
-- assigned a new/updated one (GetDscAction answers OK while in maintenance).
-- The columns are also created automatically at startup by EnsureAgentSchema
-- (idempotent) and by the schema files for fresh installs; this script is for an
-- operator applying the upgrade manually on an existing database.

-- 1. Add the maintenance columns (guarded so the script can be re-run).
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'agents' AND COLUMN_NAME = 'maintenance')
    ALTER TABLE agents ADD maintenance BIT NOT NULL DEFAULT 0;
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'agents' AND COLUMN_NAME = 'maintenance_reason')
    ALTER TABLE agents ADD maintenance_reason NVARCHAR(500) NULL;
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'agents' AND COLUMN_NAME = 'maintenance_since')
    ALTER TABLE agents ADD maintenance_since DATETIME NULL;

-- 2. Add the registration validation mode (roadmap item 1). strict (default)
--    rejects a malformed AgentId / empty NodeName; lax accepts but audits.
--    The column is also created automatically at startup by
--    EnsureDscSettingsSchema and by the schema files for fresh installs.
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'registration_validation_mode')
    ALTER TABLE dsc_settings ADD registration_validation_mode NVARCHAR(20) NOT NULL DEFAULT 'strict';

-- 2b. Add the global "deploy by group" (progressive rollout) master switch.
--     Off (default) = legacy behavior (no gating). On = gated rollout by
--     deployment group, with orphaned nodes as the last ring. The column is
--     also created automatically at startup by EnsureDscSettingsSchema and by
--     the schema files for fresh installs.
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'group_deployment_enabled')
    ALTER TABLE dsc_settings ADD group_deployment_enabled BIT NOT NULL DEFAULT 0;

-- 3. Bump the stored database version (see migration_v1.16.0.sql).
IF EXISTS (SELECT 1 FROM dsc_infra_info WHERE id = 1)
    UPDATE dsc_infra_info SET db_version = '1.17.0', updated_at = GETUTCDATE() WHERE id = 1;
ELSE
    INSERT INTO dsc_infra_info (id, web_version, db_version, updated_at) VALUES (1, '1.17.0', '1.17.0', GETUTCDATE());
