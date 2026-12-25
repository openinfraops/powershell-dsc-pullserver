-- ============================================================================
-- 2.0.0 migration (single migration for the 2.0.0 schema changes, per spec §1.5).
-- SQL Server variant. This entry owns the FN3 / FN1 safe-upgrade defaults and
-- the db_version bump. The schema changes owned by the later work packages
-- (FN2/SEC2/SEC4/OPT2/OPT3) are added to THIS SAME migration as they land.
-- ============================================================================
--
-- IMPORTANT (F32): a real pre-2.0 (v1.16.0) database never had the progressive-
-- rollout schema — deployment groups, gates, rules, group dependencies, rollout
-- policy, forced assignments and the version-scoped ring members — nor the 2.0.0
-- columns added to agents / users / dsc_settings. The baseline migration (0001)
-- is STAMPED, not run, on such a database, so this migration is the ONLY place
-- that creates these objects on an upgrade. On a fresh install the baseline does
-- not create them either. Consequently EVERY statement here is guarded
-- (IF NOT EXISTS) so running it against a fresh install (which creates the same
-- objects) or an already-upgraded database is a safe no-op.

-- ---------------------------------------------------------------------------
-- Progressive rollout: deployment rings and their supporting tables.
-- ---------------------------------------------------------------------------
IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='deployment_groups' AND xtype='U')
CREATE TABLE deployment_groups (
    id BIGINT IDENTITY(1,1) PRIMARY KEY,
    name NVARCHAR(128) NOT NULL UNIQUE,
    description NVARCHAR(MAX) NULL,
    position INT NOT NULL DEFAULT 0,
    gate_enabled BIT NOT NULL DEFAULT 1,
    created_at DATETIME2 NOT NULL DEFAULT SYSDATETIME(),
    updated_at DATETIME2 NOT NULL DEFAULT SYSDATETIME()
);

-- Progressive rollout: dependency DAG between deployment rings.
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

-- Progressive rollout: per-group rollout policy (promotion mode/threshold, safety).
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

-- Progressive rollout: materialized gate state per group.
IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='group_gate' AND xtype='U')
CREATE TABLE group_gate (
    group_id BIGINT PRIMARY KEY,
    state NVARCHAR(32) NOT NULL DEFAULT 'open',
    version NVARCHAR(128) NULL,
    config_revision INT NOT NULL DEFAULT 0,
    [percent] FLOAT NOT NULL DEFAULT 100,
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

-- Progressive rollout: append-only gate event history.
IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='group_gate_events' AND xtype='U')
CREATE TABLE group_gate_events (
    id BIGINT IDENTITY(1,1) PRIMARY KEY,
    group_id BIGINT NOT NULL,
    action NVARCHAR(64) NOT NULL,
    reason NVARCHAR(MAX) NULL,
    actor NVARCHAR(255) NULL,
    version NVARCHAR(128) NULL,
    [percent] FLOAT NULL,
    created_at DATETIME2 NOT NULL DEFAULT SYSDATETIME(),
    CONSTRAINT fk_group_gate_events_group FOREIGN KEY (group_id) REFERENCES deployment_groups(id)
);
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_group_gate_events_group' AND object_id = OBJECT_ID('group_gate_events'))
CREATE INDEX idx_group_gate_events_group ON group_gate_events(group_id, created_at);

-- A membership rule assigns nodes to a group based on a node-name regex, a tag
-- (key/value), or both. The first enabled matching rule (by priority) wins.
IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='group_rules' AND xtype='U')
CREATE TABLE group_rules (
    id BIGINT IDENTITY(1,1) PRIMARY KEY,
    group_id BIGINT NOT NULL,
    match_on NVARCHAR(16) NOT NULL DEFAULT 'name',
    name_pattern NVARCHAR(512) NULL,
    tag_key NVARCHAR(128) NULL,
    tag_value NVARCHAR(255) NULL,
    priority INT NOT NULL DEFAULT 0,
    enabled BIT NOT NULL DEFAULT 1,
    created_at DATETIME2 NOT NULL DEFAULT SYSDATETIME(),
    updated_at DATETIME2 NOT NULL DEFAULT SYSDATETIME(),
    FOREIGN KEY (group_id) REFERENCES deployment_groups(id)
);
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_group_rules_group' AND object_id = OBJECT_ID('group_rules'))
    CREATE INDEX idx_group_rules_group ON group_rules(group_id);

-- A forced assignment pins a node to a group, bypassing the auto-calculation.
IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='agent_group_assignments' AND xtype='U')
CREATE TABLE agent_group_assignments (
    agent_id NVARCHAR(128) PRIMARY KEY,
    group_id BIGINT NOT NULL,
    reason NVARCHAR(512) NULL,
    forced_by NVARCHAR(256) NULL,
    forced_at DATETIME2 NOT NULL DEFAULT SYSDATETIME(),
    FOREIGN KEY (group_id) REFERENCES deployment_groups(id)
);

-- Partie B.1 — version-scoped deployment window (see the SQLite remark).
IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='ring_deployment_members' AND xtype='U')
CREATE TABLE ring_deployment_members (
    group_id BIGINT NOT NULL,
    version NVARCHAR(128) NOT NULL,
    agent_id NVARCHAR(128) NOT NULL,
    CONSTRAINT pk_ring_deployment_members PRIMARY KEY (group_id, version, agent_id),
    CONSTRAINT fk_ring_deployment_members_group FOREIGN KEY (group_id) REFERENCES deployment_groups(id),
    CONSTRAINT fk_ring_deployment_members_agent FOREIGN KEY (agent_id) REFERENCES agents(agent_id)
);
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_ring_deployment_members_group' AND object_id = OBJECT_ID('ring_deployment_members'))
CREATE INDEX idx_ring_deployment_members_group ON ring_deployment_members(group_id, version);

-- ---------------------------------------------------------------------------
-- Progressive rollout: per-node effective group ring (NULL = orphan) and the
-- quarantine flag (an agent without a tag is not served any configuration); the
-- version of the pinned deployment window on a group gate; and live tunables.
-- ---------------------------------------------------------------------------
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'agents' AND COLUMN_NAME = 'effective_group_id') ALTER TABLE agents ADD effective_group_id INT NULL;
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'agents' AND COLUMN_NAME = 'quarantined') ALTER TABLE agents ADD quarantined BIT NOT NULL DEFAULT 0;
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_agents_effective_group' AND object_id = OBJECT_ID('agents')) CREATE INDEX idx_agents_effective_group ON agents(effective_group_id);
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'group_gate' AND COLUMN_NAME = 'deploying_version') ALTER TABLE group_gate ADD deploying_version NVARCHAR(128) NULL;
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'rollout_membership_refresh_batch') ALTER TABLE dsc_settings ADD rollout_membership_refresh_batch INT NULL;
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'group_deployment_paused') ALTER TABLE dsc_settings ADD group_deployment_paused BIT NOT NULL DEFAULT 0;

-- ---------------------------------------------------------------------------
-- 2.0.0 columns on the base tables.
-- ---------------------------------------------------------------------------
-- agents: maintenance window + served / applied configuration snapshot.
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'agents' AND COLUMN_NAME = 'maintenance') ALTER TABLE agents ADD maintenance BIT NOT NULL DEFAULT 0;
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'agents' AND COLUMN_NAME = 'maintenance_reason') ALTER TABLE agents ADD maintenance_reason NVARCHAR(500) NULL;
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'agents' AND COLUMN_NAME = 'maintenance_since') ALTER TABLE agents ADD maintenance_since DATETIME NULL;
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'agents' AND COLUMN_NAME = 'served_config_name') ALTER TABLE agents ADD served_config_name NVARCHAR(255) NULL;
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'agents' AND COLUMN_NAME = 'served_config_checksum') ALTER TABLE agents ADD served_config_checksum NVARCHAR(128) NULL;
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'agents' AND COLUMN_NAME = 'applied_config_name') ALTER TABLE agents ADD applied_config_name NVARCHAR(255) NULL;
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'agents' AND COLUMN_NAME = 'applied_config_checksum') ALTER TABLE agents ADD applied_config_checksum NVARCHAR(128) NULL;
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'agents' AND COLUMN_NAME = 'applied_at') ALTER TABLE agents ADD applied_at DATETIME NULL;

-- users: pending SAML subject (a NameID format that was accepted but not yet
-- bound) used by the federated-identity workflow.
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'users' AND COLUMN_NAME = 'saml_subject_pending') ALTER TABLE users ADD saml_subject_pending NVARCHAR(512) NULL;
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'users' AND COLUMN_NAME = 'saml_subject_pending_format') ALTER TABLE users ADD saml_subject_pending_format NVARCHAR(128) NULL;

-- dsc_settings: registration validation / quarantine / group-deployment config.
-- These are added with the fresh-install (secure) default and then re-evaluated
-- below by the safe-upgrade default based on the number of existing agents.
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'registration_validation_mode') ALTER TABLE dsc_settings ADD registration_validation_mode NVARCHAR(20) NOT NULL DEFAULT 'strict';
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'quarantine_enabled') ALTER TABLE dsc_settings ADD quarantine_enabled BIT NOT NULL DEFAULT 1;
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'group_deployment_enabled') ALTER TABLE dsc_settings ADD group_deployment_enabled BIT NOT NULL DEFAULT 0;
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'config_revision') ALTER TABLE dsc_settings ADD config_revision INT NOT NULL DEFAULT 0;
GO

-- Safe upgrade defaults (FN3/F12, FN1/F2): 'lax' / quarantine off on an upgrade
-- (agents already exist → pre-2.0.0 behaviour), 'strict' / quarantine on for a
-- fresh install. The CASE is evaluated at migration time.
UPDATE dsc_settings SET
    registration_validation_mode = CASE WHEN (SELECT COUNT(*) FROM agents) > 0 THEN 'lax' ELSE 'strict' END,
    quarantine_enabled           = CASE WHEN (SELECT COUNT(*) FROM agents) > 0 THEN 0 ELSE 1 END
WHERE id = 1;

-- Raise the recorded schema version (read by the "About" page).
UPDATE dsc_infra_info SET db_version = '2.0.0', updated_at = GETUTCDATE() WHERE id = 1;

-- SEC4/F15 — SAML NameID formats that are not stable (R12). emailAddress /
-- unspecified / empty NameID formats identify a principal by a value the IdP can
-- reassign; only persistent (or a user_mapping.subject claim) is immutable by
-- contract. Default 0 (refuse) on a fresh install. Guarded so it is idempotent.
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'saml_allow_mutable_nameid')
    ALTER TABLE dsc_settings ADD saml_allow_mutable_nameid BIT NOT NULL DEFAULT 0;
GO

-- Upgrade: a database that already holds a SAML binding using a mutable format
-- must keep working. Set the escape hatch to 1 so those accounts are not locked
-- out on upgrade; an operator can then migrate the IdP to persistent and clear
-- it. Skipped when there is no such binding (or the dsc_settings row is absent).
IF EXISTS (SELECT 1 FROM dsc_settings WHERE id = 1)
BEGIN
    IF EXISTS (SELECT 1 FROM users
               WHERE source = 'saml'
                 AND saml_subject IS NOT NULL
                 AND (saml_subject_format IS NULL
                      OR saml_subject_format = ''
                      OR LOWER(saml_subject_format) IN ('urn:oasis:names:tc:saml:1.1:nameid-format:emailaddress',
                                                        'urn:oasis:names:tc:saml:1.1:nameid-format:unspecified',
                                                        'urn:oasis:names:tc:saml:2.0:nameid-format:emailaddress',
                                                        'urn:oasis:names:tc:saml:2.0:nameid-format:unspecified')))
    BEGIN
        UPDATE dsc_settings SET saml_allow_mutable_nameid = 1 WHERE id = 1;
    END
END

-- SEC2/F13 (R6) — case-insensitive unique key on agents.agent_id, matching SQL
-- Server's default case-insensitive collation so a duplicate differing only by
-- case is rejected everywhere. Guarded so it is idempotent.
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_agents_agent_id_nocase' AND object_id = OBJECT_ID('agents'))
    CREATE UNIQUE INDEX idx_agents_agent_id_nocase ON agents(agent_id);

-- FN2/F10 — observation window for deployment gates (see the SQLite comment).
-- Guarded so each column is added at most once.
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'group_gate' AND COLUMN_NAME = 'satisfied_since')
    ALTER TABLE group_gate ADD satisfied_since DATETIME2 NULL;
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'group_gate' AND COLUMN_NAME = 'satisfied_version')
    ALTER TABLE group_gate ADD satisfied_version NVARCHAR(64) NULL;

-- OPT2/F18 — index for the lookups that matter. agents(node_name) is used by
-- registration and name rules. configuration_model gains a persisted computed
-- column name_lc = LOWER(name) with an index on it, so the LOWER(name) =
-- LOWER(?) lookups become index searches (the query references name_lc). Guarded
-- so each is idempotent.
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_agents_node_name' AND object_id = OBJECT_ID('agents'))
    CREATE INDEX idx_agents_node_name ON agents(node_name);
IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'configuration_model' AND COLUMN_NAME = 'name_lc')
    ALTER TABLE configuration_model ADD name_lc AS LOWER(name) PERSISTED;
GO
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_cfgmodel_name_lc' AND object_id = OBJECT_ID('configuration_model'))
    CREATE INDEX idx_cfgmodel_name_lc ON configuration_model(name_lc);
