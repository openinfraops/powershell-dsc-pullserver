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

-- ---------------------------------------------------------------------------
-- 4. Progressive rollout (deployment rings / gate). v1.17.0.
--
-- The tables and columns below are also created automatically at startup by
-- EnsureRolloutSchema (idempotent) and by the schema files for fresh installs;
-- this section is for an operator applying the upgrade manually on an existing
-- database without starting the application.
-- ---------------------------------------------------------------------------

-- 4a. Per-node applied/served version tracking on agents.
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'agents' AND COLUMN_NAME = 'served_config_name')
    ALTER TABLE agents ADD served_config_name NVARCHAR(255) NULL;
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'agents' AND COLUMN_NAME = 'served_config_checksum')
    ALTER TABLE agents ADD served_config_checksum NVARCHAR(128) NULL;
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'agents' AND COLUMN_NAME = 'applied_config_name')
    ALTER TABLE agents ADD applied_config_name NVARCHAR(255) NULL;
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'agents' AND COLUMN_NAME = 'applied_config_checksum')
    ALTER TABLE agents ADD applied_config_checksum NVARCHAR(128) NULL;
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'agents' AND COLUMN_NAME = 'applied_at')
    ALTER TABLE agents ADD applied_at DATETIME NULL;

-- 4b. Per-ring gate_enabled on deployment_groups.
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'deployment_groups' AND COLUMN_NAME = 'gate_enabled')
    ALTER TABLE deployment_groups ADD gate_enabled BIT NOT NULL DEFAULT 1;

-- 4c. Dependency DAG between deployment rings.
IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='group_dependencies' AND xtype='U')
CREATE TABLE group_dependencies (
    id BIGINT IDENTITY(1,1) PRIMARY KEY,
    group_id BIGINT NOT NULL,
    depends_on_group_id BIGINT NOT NULL,
    created_at DATETIME2 NOT NULL DEFAULT SYSDATETIME(),
    CONSTRAINT uq_group_dependencies UNIQUE (group_id, depends_on_group_id),
    CONSTRAINT fk_group_dependencies_group FOREIGN KEY (group_id) REFERENCES deployment_groups(id),
    CONSTRAINT fk_group_dependencies_dep FOREIGN KEY (depends_on_group_id) REFERENCES deployment_groups(id)
);
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_group_dependencies_group' AND object_id = OBJECT_ID('group_dependencies'))
CREATE INDEX idx_group_dependencies_group ON group_dependencies(group_id);

-- 4d. Per-group rollout policy (promotion mode/threshold, safety).
IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='group_rollout_policy' AND xtype='U')
CREATE TABLE group_rollout_policy (
    group_id BIGINT PRIMARY KEY,
    gate_enabled BIT NOT NULL DEFAULT 1,
    promotion_mode NVARCHAR(20) NOT NULL DEFAULT 'automatic',
    promotion_percent FLOAT NOT NULL DEFAULT 100,
    failure_tolerance_percent FLOAT NOT NULL DEFAULT 10,
    observation_minutes INT NOT NULL DEFAULT 0,
    empty_dependency NVARCHAR(10) NOT NULL DEFAULT 'block',
    updated_at DATETIME2 NOT NULL DEFAULT SYSDATETIME(),
    CONSTRAINT fk_group_rollout_policy_group FOREIGN KEY (group_id) REFERENCES deployment_groups(id)
);

-- 4e. Materialized gate state per group.
IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='group_gate' AND xtype='U')
CREATE TABLE group_gate (
    group_id BIGINT PRIMARY KEY,
    state NVARCHAR(32) NOT NULL DEFAULT 'open',
    version NVARCHAR(128) NULL,
    config_revision INT NOT NULL DEFAULT 0,
    percent FLOAT NOT NULL DEFAULT 100,
    applied_members INT NOT NULL DEFAULT 0,
    validated_members INT NOT NULL DEFAULT 0,
    total_members INT NOT NULL DEFAULT 0,
    blocking_group_id BIGINT NULL,
    blocking_reason NVARCHAR(MAX) NULL,
    missing_nodes NVARCHAR(MAX) NULL,
    forced_version NVARCHAR(128) NULL,
    forced_by NVARCHAR(255) NULL,
    forced_reason NVARCHAR(MAX) NULL,
    forced_at DATETIME NULL,
    frozen_manually BIT NOT NULL DEFAULT 0,
    updated_at DATETIME2 NOT NULL DEFAULT SYSDATETIME(),
    CONSTRAINT fk_group_gate_group FOREIGN KEY (group_id) REFERENCES deployment_groups(id)
);

-- 4f. Append-only gate event history.
IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='group_gate_events' AND xtype='U')
CREATE TABLE group_gate_events (
    id BIGINT IDENTITY(1,1) PRIMARY KEY,
    group_id BIGINT NOT NULL,
    action NVARCHAR(64) NOT NULL,
    reason NVARCHAR(MAX) NULL,
    actor NVARCHAR(255) NULL,
    version NVARCHAR(128) NULL,
    percent FLOAT NULL,
    created_at DATETIME2 NOT NULL DEFAULT SYSDATETIME(),
    CONSTRAINT fk_group_gate_events_group FOREIGN KEY (group_id) REFERENCES deployment_groups(id)
);
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_group_gate_events_group' AND object_id = OBJECT_ID('group_gate_events'))
CREATE INDEX idx_group_gate_events_group ON group_gate_events(group_id, created_at);

-- 4g. R10: global configuration revision counter + per-gate revision stamp.
--     Bumped on every configuration publish so the pull path can reject a
--     persisted gate decision that predates a publish at O(1) cost, instead of
--     recomputing the ring's version per pull (R10). Both columns default to 0,
--     and are also created automatically at startup by EnsureDscSettingsSchema /
--     EnsureRolloutSchema for existing databases.
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'config_revision')
    ALTER TABLE dsc_settings ADD config_revision INT NOT NULL DEFAULT 0;
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'group_gate' AND COLUMN_NAME = 'config_revision')
    ALTER TABLE group_gate ADD config_revision INT NOT NULL DEFAULT 0;
