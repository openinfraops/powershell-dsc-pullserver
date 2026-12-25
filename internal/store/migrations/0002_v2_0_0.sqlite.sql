-- ============================================================================
-- 2.0.0 migration (single migration for the 2.0.0 schema changes, per spec §1.5).
-- This entry owns the FN3 / FN1 safe-upgrade defaults and the db_version bump.
-- The schema changes owned by the later work packages (FN2/SEC2/SEC4/OPT2/OPT3)
-- are added to THIS SAME migration as they land, never as separate scripts.
-- ============================================================================
--
-- IMPORTANT (F32): a real pre-2.0 (v1.16.0) database never had the
-- progressive-rollout schema — deployment groups, gates, rules, group
-- dependencies, rollout policy, forced assignments and the version-scoped ring
-- members — nor the 2.0.0 columns added to agents / users / dsc_settings. The
-- baseline migration (0001) is STAMPED, not run, on such a database, so this
-- migration is the ONLY place that creates these objects on an upgrade. On a
-- fresh install the baseline does not create them either. The CREATE TABLE /
-- CREATE INDEX statements are guarded with IF NOT EXISTS (the SQLite delta is
-- idempotent for the schema-shaping statements); the ADD COLUMN statements add
-- columns that neither the baseline nor an earlier run of this migration created,
-- so they run once.

-- ---------------------------------------------------------------------------
-- Progressive rollout: deployment rings and their supporting tables.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS deployment_groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    description TEXT,
    position INTEGER DEFAULT 0,
    gate_enabled INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Progressive rollout: dependency DAG between deployment rings.
CREATE TABLE IF NOT EXISTS group_dependencies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id INTEGER NOT NULL,
    depends_on_group_id INTEGER NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (group_id, depends_on_group_id),
    FOREIGN KEY (group_id) REFERENCES deployment_groups(id),
    FOREIGN KEY (depends_on_group_id) REFERENCES deployment_groups(id)
);
CREATE INDEX IF NOT EXISTS idx_group_dependencies_group ON group_dependencies(group_id);

-- Progressive rollout: per-group rollout policy (promotion mode/threshold, safety).
CREATE TABLE IF NOT EXISTS group_rollout_policy (
    group_id INTEGER PRIMARY KEY,
    gate_enabled INTEGER NOT NULL DEFAULT 1,
    promotion_mode TEXT NOT NULL DEFAULT 'automatic',
    promotion_percent REAL NOT NULL DEFAULT 100,
    failure_tolerance_percent REAL NOT NULL DEFAULT 10,
    observation_minutes INTEGER NOT NULL DEFAULT 0,
    empty_dependency TEXT NOT NULL DEFAULT 'block',
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (group_id) REFERENCES deployment_groups(id)
);

-- Progressive rollout: materialized gate state per group.
CREATE TABLE IF NOT EXISTS group_gate (
    group_id INTEGER PRIMARY KEY,
    state TEXT NOT NULL DEFAULT 'open',
    version TEXT,
    config_revision INTEGER NOT NULL DEFAULT 0,
    percent REAL NOT NULL DEFAULT 100,
    applied_members INTEGER NOT NULL DEFAULT 0,
    validated_members INTEGER NOT NULL DEFAULT 0,
    total_members INTEGER NOT NULL DEFAULT 0,
    blocking_group_id INTEGER,
    blocking_reason TEXT,
    missing_nodes TEXT,
    forced_version TEXT,
    forced_by TEXT,
    forced_reason TEXT,
    forced_at TIMESTAMP,
    frozen_manually INTEGER NOT NULL DEFAULT 0,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (group_id) REFERENCES deployment_groups(id)
);

-- Progressive rollout: append-only gate event history (who forced/froze when and why).
CREATE TABLE IF NOT EXISTS group_gate_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id INTEGER NOT NULL,
    action TEXT NOT NULL,
    reason TEXT,
    actor TEXT,
    version TEXT,
    percent REAL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (group_id) REFERENCES deployment_groups(id)
);
CREATE INDEX IF NOT EXISTS idx_group_gate_events_group ON group_gate_events(group_id, created_at);

-- A membership rule assigns nodes to a group based on a node-name regex, a tag
-- (key/value), or both. The first enabled matching rule (by priority) wins.
CREATE TABLE IF NOT EXISTS group_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id INTEGER NOT NULL,
    match_on TEXT NOT NULL DEFAULT 'name',
    name_pattern TEXT,
    tag_key TEXT,
    tag_value TEXT,
    priority INTEGER DEFAULT 0,
    enabled INTEGER DEFAULT 1,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (group_id) REFERENCES deployment_groups(id)
);
CREATE INDEX IF NOT EXISTS idx_group_rules_group ON group_rules(group_id);

-- A forced assignment pins a node to a group, bypassing the auto-calculation.
CREATE TABLE IF NOT EXISTS agent_group_assignments (
    agent_id TEXT PRIMARY KEY,
    group_id INTEGER NOT NULL,
    reason TEXT,
    forced_by TEXT,
    forced_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (group_id) REFERENCES deployment_groups(id)
);

-- Partie B.1 — version-scoped deployment window: the pinned set of ring members
-- recorded when a ring starts deploying a new version (stable denominator for
-- the promotion ratio).
CREATE TABLE IF NOT EXISTS ring_deployment_members (
    group_id INTEGER NOT NULL,
    version TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    PRIMARY KEY (group_id, version, agent_id),
    FOREIGN KEY (group_id) REFERENCES deployment_groups(id),
    FOREIGN KEY (agent_id) REFERENCES agents(agent_id)
);
CREATE INDEX IF NOT EXISTS idx_ring_deployment_members_group ON ring_deployment_members(group_id, version);

-- ---------------------------------------------------------------------------
-- Progressive rollout: per-node effective group ring + quarantine flag, the
-- version of the pinned deployment window, live tunables, and the 2.0.0 columns
-- on the base tables. These ADD COLUMN statements add columns that neither the
-- baseline nor an earlier run created.
-- ---------------------------------------------------------------------------
ALTER TABLE agents ADD COLUMN effective_group_id INTEGER NULL;
ALTER TABLE agents ADD COLUMN quarantined INTEGER NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_agents_effective_group ON agents(effective_group_id);
ALTER TABLE group_gate ADD COLUMN deploying_version TEXT NULL;
ALTER TABLE dsc_settings ADD COLUMN rollout_membership_refresh_batch INTEGER NULL;
ALTER TABLE dsc_settings ADD COLUMN group_deployment_paused INTEGER NOT NULL DEFAULT 0;

-- agents: maintenance window + served / applied configuration snapshot.
ALTER TABLE agents ADD COLUMN maintenance INTEGER NOT NULL DEFAULT 0;
ALTER TABLE agents ADD COLUMN maintenance_reason TEXT NULL;
ALTER TABLE agents ADD COLUMN maintenance_since TIMESTAMP NULL;
ALTER TABLE agents ADD COLUMN served_config_name TEXT NULL;
ALTER TABLE agents ADD COLUMN served_config_checksum TEXT NULL;
ALTER TABLE agents ADD COLUMN applied_config_name TEXT NULL;
ALTER TABLE agents ADD COLUMN applied_config_checksum TEXT NULL;
ALTER TABLE agents ADD COLUMN applied_at TIMESTAMP NULL;

-- users: pending SAML subject (a NameID format that was accepted but not yet
-- bound) used by the federated-identity workflow.
ALTER TABLE users ADD COLUMN saml_subject_pending TEXT;
ALTER TABLE users ADD COLUMN saml_subject_pending_format TEXT;

-- dsc_settings: registration validation / quarantine / group-deployment config.
-- Added with the fresh-install (secure) default and then re-evaluated below by
-- the safe-upgrade default based on the number of existing agents.
ALTER TABLE dsc_settings ADD COLUMN registration_validation_mode TEXT NOT NULL DEFAULT 'strict';
ALTER TABLE dsc_settings ADD COLUMN quarantine_enabled INTEGER NOT NULL DEFAULT 1;
ALTER TABLE dsc_settings ADD COLUMN group_deployment_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE dsc_settings ADD COLUMN config_revision INTEGER NOT NULL DEFAULT 0;

-- Safe upgrade defaults (FN3/F12, FN1/F2):
--   * registration_validation_mode: 'lax' on an upgrade (the database already
--     holds agents → keep the pre-2.0.0 behaviour), 'strict' on a fresh install.
--   * quarantine_enabled: 0 on an upgrade (agents exist → tagless nodes stay
--     Orphans, the pre-2.0.0 behaviour), 1 on a fresh install (secure default).
-- The CASE is evaluated at migration time, so a database that already holds
-- agents is never locked down behind the secure default, and a fresh install
-- keeps the secure default.
UPDATE dsc_settings SET
    registration_validation_mode = CASE WHEN (SELECT COUNT(*) FROM agents) > 0 THEN 'lax' ELSE 'strict' END,
    quarantine_enabled           = CASE WHEN (SELECT COUNT(*) FROM agents) > 0 THEN 0 ELSE 1 END
WHERE id = 1;

-- Raise the recorded schema version (read by the "About" page). The app version
-- is bumped separately (the version commit, F8); this is the schema version.
UPDATE dsc_infra_info SET db_version = '2.0.0', updated_at = CURRENT_TIMESTAMP WHERE id = 1;

-- SEC4/F15 — SAML NameID formats that are not stable (R12). emailAddress /
-- unspecified / empty NameID formats identify a principal by a value the IdP can
-- reassign (an e-mail address, a display name); only persistent (or a subject
-- from a configured user_mapping.subject claim) is immutable by contract. This
-- column is the operator's explicit escape hatch: when 1, those mutable formats
-- are still accepted to bind a federated identity; when 0 (the fresh-install
-- default) a login that relies on them is refused.
ALTER TABLE dsc_settings ADD COLUMN saml_allow_mutable_nameid INTEGER NOT NULL DEFAULT 0;

-- Upgrade: a database that already holds a SAML binding using a mutable format
-- (an e-mail/unspecified/empty NameID, or a NULL format with a subject) must keep
-- working. Set the escape hatch to 1 so those accounts are not locked out on
-- upgrade; an operator can then migrate the IdP to persistent and clear it.
UPDATE dsc_settings SET saml_allow_mutable_nameid = 1
WHERE id = 1
  AND EXISTS (SELECT 1 FROM users
              WHERE source = 'saml'
                AND saml_subject IS NOT NULL
                AND (saml_subject_format IS NULL
                     OR saml_subject_format = ''
                     OR LOWER(saml_subject_format) IN ('urn:oasis:names:tc:saml:1.1:nameid-format:emailaddress',
                                                       'urn:oasis:names:tc:saml:1.1:nameid-format:unspecified',
                                                       'urn:oasis:names:tc:saml:2.0:nameid-format:emailaddress',
                                                       'urn:oasis:names:tc:saml:2.0:nameid-format:unspecified')));

-- SEC2/F13 (R6) — the same GUID can arrive braced, hyphenless, upper- or
-- lower-case. New registrations are canonicalised at the boundary (ExtractAgentId
-- / CanonicalAgentID store the lower-cased dashed form), so the agent_id is
-- unique by construction. This index makes the unique key ALSO behave the same on
-- SQLite (case-sensitive) and SQL Server (case-insensitive) for any path that
-- bypasses the boundary, rejecting a duplicate that differs only by case. On a
-- fresh install the agents table is empty, so the index is created cleanly.
CREATE UNIQUE INDEX IF NOT EXISTS idx_agents_agent_id_nocase ON agents(agent_id COLLATE NOCASE);

-- FN2/F10 — observation window for deployment gates. A ring opens only after its
-- dependencies have continuously satisfied the promotion threshold for
-- observation_minutes. satisfied_since records when the current soak began;
-- satisfied_version scopes it to the ring's current configuration snapshot so a
-- new version restarts the clock. They are written by dedicated helpers
-- (observationElapsed / clearObservation); setGroupGateState deliberately does
-- not name them in its ON CONFLICT list, so they survive a gate refresh.
ALTER TABLE group_gate ADD COLUMN satisfied_since TIMESTAMP NULL;
ALTER TABLE group_gate ADD COLUMN satisfied_version TEXT NULL;

-- OPT2/F18 — index for the lookups that matter. agents(node_name) is used by
-- registration and by name-based rules; configuration_model(name) serves the
-- LOWER(name) = LOWER(?) lookups. The expression index on LOWER(name) is used
-- when the query keeps the same expression (SQLite); the 5 config lookups do.
CREATE INDEX IF NOT EXISTS idx_agents_node_name ON agents(node_name);
CREATE INDEX IF NOT EXISTS idx_cfgmodel_name_lc ON configuration_model(LOWER(name));
