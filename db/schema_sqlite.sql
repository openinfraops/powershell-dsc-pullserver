-- Table for key/value tags per agent
CREATE TABLE IF NOT EXISTS agent_tags (
    agent_id TEXT,
    tag_key TEXT NOT NULL,
    tag_value TEXT NOT NULL,
    PRIMARY KEY (agent_id, tag_key, tag_value),
    FOREIGN KEY (agent_id) REFERENCES agents(agent_id)
);

-- Deployment groups (rings). A managed node belongs to exactly one effective
-- group: a forced assignment (agent_group_assignments) if set, otherwise the
-- first matching membership rule (group_rules).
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

-- Table for user API tokens
CREATE TABLE IF NOT EXISTS user_api_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    token_sha256 TEXT NULL,
    label TEXT,
    is_active BOOLEAN DEFAULT 1,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    revoked_at TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
);
-- The idx_user_api_tokens_sha256 unique index is deliberately NOT created here:
-- on a pre-existing database the column token_sha256 may not exist yet (added by
-- a later release), so a CREATE INDEX would fail with "no such column". It is
-- created idempotently by EnsureAPITokenSchema (runs right after this schema)
-- for both fresh and existing databases.
-- Table for uploaded DSC modules
CREATE TABLE IF NOT EXISTS modules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    checksum TEXT NOT NULL,
    zip_blob BLOB NOT NULL,
    uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
-- Table for DSC report history
CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT,
    job_id TEXT,
    report_format_version TEXT,
    operation_type TEXT,
    refresh_mode TEXT,
    status TEXT,
    start_time TEXT,
    end_time TEXT,
    reboot_requested TEXT,
    errors TEXT,           -- JSON array
    status_data TEXT,      -- JSON array
    additional_data TEXT,  -- JSON array
    mof_applied INTEGER DEFAULT 0, -- Indicates whether a MOF has been applied (0 or 1)
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    raw_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_reports_agent_id ON reports(agent_id);

-- Table to group DSC errors by fingerprint (one distinct issue).
CREATE TABLE IF NOT EXISTS error_groups (
    fingerprint TEXT PRIMARY KEY,
    category TEXT,
    resource_type TEXT,
    sample_message TEXT,
    first_seen TIMESTAMP,
    last_seen TIMESTAMP,
    first_config_version TEXT,
    status TEXT DEFAULT 'open',
    status_changed_by TEXT,
    status_changed_at TIMESTAMP,
    note TEXT,
    last_alerted_at TIMESTAMP,
    archived INTEGER DEFAULT 0
);
-- Table to count occurrences per node and fingerprint (one row per pair).
CREATE TABLE IF NOT EXISTS error_occurrences (
    fingerprint TEXT,
    node_id TEXT,
    first_seen TIMESTAMP,
    last_seen TIMESTAMP,
    count INTEGER DEFAULT 1,
    last_report_id INTEGER,
    PRIMARY KEY (fingerprint, node_id)
);
CREATE INDEX IF NOT EXISTS idx_error_occ_fp_lastseen ON error_occurrences(fingerprint, last_seen);
CREATE INDEX IF NOT EXISTS idx_error_occ_node ON error_occurrences(node_id);
-- Table tracking the last observed state of each resource under a configuration,
-- so state transitions (drift) can be detected incrementally per report.
CREATE TABLE IF NOT EXISTS drift_state (
    agent_id TEXT NOT NULL,
    config_checksum TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    resource_name TEXT,
    instance_name TEXT,
    module_name TEXT,
    config_version TEXT,
    last_state INTEGER NOT NULL DEFAULT -1,
    transition_count INTEGER NOT NULL DEFAULT 0,
    first_seen TIMESTAMP,
    last_seen TIMESTAMP,
    last_flip TIMESTAMP,
    PRIMARY KEY (agent_id, config_checksum, resource_id)
);
-- Detected configuration drift events (a resource drifting under an unchanged
-- configuration). One row per (agent, config checksum, resource).
CREATE TABLE IF NOT EXISTS drift_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL,
    config_checksum TEXT NOT NULL,
    config_version TEXT,
    resource_id TEXT NOT NULL,
    resource_name TEXT,
    instance_name TEXT,
    module_name TEXT,
    drift_type TEXT,
    transition_count INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'open',
    first_seen TIMESTAMP,
    last_seen TIMESTAMP,
    last_alerted_at TIMESTAMP,
    UNIQUE (agent_id, config_checksum, resource_id)
);
CREATE INDEX IF NOT EXISTS idx_drift_events_status ON drift_events(status, last_seen);
-- Table to track DSC infrastructure information (web version, db version, update date)
CREATE TABLE IF NOT EXISTS dsc_infra_info (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    web_version TEXT DEFAULT '0.0.1',
    db_version TEXT DEFAULT '1.17.0',
    latest_release TEXT,
    latest_release_url TEXT,
    update_available INTEGER DEFAULT 0,
    release_check_ok INTEGER DEFAULT 0,
    release_checked_at TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
INSERT OR IGNORE INTO dsc_infra_info (id, web_version, db_version, updated_at) VALUES (1, '0.0.1', '1.17.0', CURRENT_TIMESTAMP);
UPDATE dsc_infra_info SET db_version = '1.17.0', updated_at = CURRENT_TIMESTAMP WHERE id = 1;

CREATE TABLE IF NOT EXISTS scheduler_tasks (
    task_name TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    next_run_at TIMESTAMP NULL,
    last_run_at TIMESTAMP NULL,
    last_status TEXT NOT NULL DEFAULT 'idle',
    last_message TEXT NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS configuration_repo_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    enabled INTEGER NOT NULL DEFAULT 0,
    repository_url TEXT NOT NULL DEFAULT '',
    branch TEXT NOT NULL DEFAULT 'main',
    checkout_directory TEXT NOT NULL DEFAULT 'data/configuration-repository',
    compiler_script TEXT NOT NULL DEFAULT 'scripts/Compile-Configurations.ps1',
    powershell_executable TEXT NOT NULL DEFAULT 'pwsh',
    repository_username TEXT NOT NULL DEFAULT '',
    repository_password TEXT NOT NULL DEFAULT '',
    sync_interval_mins INTEGER NOT NULL DEFAULT 60,
    compile_on_node_registration INTEGER NOT NULL DEFAULT 0,
    legacy_imported INTEGER NOT NULL DEFAULT 0,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
INSERT OR IGNORE INTO configuration_repo_settings (id) VALUES (1);

-- DSC settings stored in the database (single row id=1), hot-adjustable via the
-- admin API without a restart. Control certificate renewal (§2.2.2.8).
CREATE TABLE IF NOT EXISTS dsc_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    certificate_rotation_enabled INTEGER NOT NULL DEFAULT 0,
    certificate_renewal_days INTEGER NOT NULL DEFAULT 30,
    legacy_imported INTEGER NOT NULL DEFAULT 0,
    reregistration_mode TEXT NOT NULL DEFAULT 'deny',
    ephemeral_reregistration_mode TEXT NOT NULL DEFAULT 'approval',
    default_persistent INTEGER NOT NULL DEFAULT 1,
    persistent_name_regex TEXT NULL,
    non_persistent_name_regex TEXT NULL,
    drift_enabled INTEGER NULL,
    drift_detection_interval_mins INTEGER NULL,
    drift_transition_threshold INTEGER NULL,
    drift_period_hours INTEGER NULL,
    drift_alert_repeat_minutes INTEGER NULL,
    drift_max_resources_per_report INTEGER NULL,
    registration_validation_mode TEXT NOT NULL DEFAULT 'strict',
    group_deployment_enabled INTEGER NOT NULL DEFAULT 0,
    config_revision INTEGER NOT NULL DEFAULT 0,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
INSERT OR IGNORE INTO dsc_settings (id, certificate_rotation_enabled, certificate_renewal_days, legacy_imported) VALUES (1, 0, 30, 1);

CREATE TABLE IF NOT EXISTS scheduler_task_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_name TEXT NOT NULL,
    started_at TIMESTAMP NOT NULL,
    finished_at TIMESTAMP NULL,
    status TEXT NOT NULL,
    message TEXT NULL,
    trigger_source TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_scheduler_runs_task_started ON scheduler_task_runs(task_name, started_at DESC);

-- Schema for the agents table

CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY,
    node_name TEXT,
    lcm_version TEXT,
    registration_type TEXT,
    certificate_thumbprint TEXT,
    certificate_subject TEXT,
    certificate_issuer TEXT,
    certificate_notbefore TEXT,
    certificate_notafter TEXT,
    certificate_public_key TEXT NULL,
    certificate_key_algorithm TEXT NULL,
    certificate_der TEXT NULL,
    registered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_communication TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    has_error_last_report BOOLEAN DEFAULT 0,
    needs_recompile INTEGER DEFAULT 0,
    force_cert_rotation INTEGER DEFAULT 0,
    deleted_at TIMESTAMP NULL,
    deleted_by TEXT NULL,
    state TEXT,
    reboot_pending INTEGER DEFAULT 0,
    reboot_pending_since TIMESTAMP NULL,
    reboot_requested_by TEXT NULL,
    reboot_loop INTEGER DEFAULT 0,
    reboot_request_count INTEGER DEFAULT 0,
    persistent INTEGER DEFAULT 0,
    reregistration_window_until TIMESTAMP NULL,
    maintenance INTEGER DEFAULT 0,
    maintenance_reason TEXT NULL,
    maintenance_since TIMESTAMP NULL,
    served_config_name TEXT NULL,
    served_config_checksum TEXT NULL,
    applied_config_name TEXT NULL,
    applied_config_checksum TEXT NULL,
    applied_at TIMESTAMP NULL
);
-- Index on the certificate thumbprint: the DSC middleware compares
-- certificate_thumbprint = ? (thumbprint already lowercased) on each request;
-- the index avoids a full table scan (issue #73).
CREATE INDEX IF NOT EXISTS idx_agents_certificate_thumbprint ON agents(certificate_thumbprint);
-- Migration: add the has_error_last_report column if needed
-- Only run if the database version is earlier than 0.0.3
-- If the version was < 0.0.3, then add the column
-- (Note: SQLite does not support IF NOT EXISTS on ALTER TABLE, so handle the error in code or script)
-- Run manually or via a Go migration script:
-- ALTER TABLE agents ADD COLUMN has_error_last_report BOOLEAN DEFAULT 0;


-- 1-n relation table for configuration names
CREATE TABLE IF NOT EXISTS agent_configurations (
    agent_id TEXT,
    configuration_name TEXT,
    PRIMARY KEY (agent_id, configuration_name),
    FOREIGN KEY (agent_id) REFERENCES agents(agent_id)
);

CREATE TABLE IF NOT EXISTS agent_ips (
    agent_id TEXT,
    ip_address TEXT,
    PRIMARY KEY (agent_id, ip_address),
    FOREIGN KEY (agent_id) REFERENCES agents(agent_id)
);

-- Table for customizable properties
CREATE TABLE IF NOT EXISTS properties (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    description TEXT,
    priority INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS node_properties (
    node_id TEXT NOT NULL,
    property_id INTEGER NOT NULL,
    value TEXT,
    PRIMARY KEY (node_id, property_id),
    FOREIGN KEY (property_id) REFERENCES properties(id)
);

CREATE TABLE IF NOT EXISTS configuration_model (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    original_name TEXT,
    previous_id INTEGER,
    upload_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    uploaded_by TEXT NOT NULL,
    mof_file BLOB NOT NULL,
    last_usage TIMESTAMP,
    FOREIGN KEY (previous_id) REFERENCES configuration_model(id)
);


-- Table for users
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    first_name TEXT NOT NULL,
    last_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    is_active BOOLEAN DEFAULT 1,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_logon_date TIMESTAMP,
    role TEXT DEFAULT 'user',
    source TEXT DEFAULT 'local',
    saml_issuer TEXT,
    saml_subject TEXT,
    saml_subject_format TEXT,
    saml_subject_pending TEXT,
    saml_subject_pending_format TEXT
);
-- A SAML account is bound to its immutable federated identity (IdP issuer +
-- assertion Subject/NameID), never to the mutable e-mail. The unique index
-- on (saml_issuer, saml_subject) is created by EnsureSAMLUsersSchema, which also
-- backfills these columns on an existing database (CREATE TABLE IF NOT EXISTS is
-- a no-op there, so creating the index in this file would fail on the missing
-- columns). A plain UNIQUE index allows multiple NULLs, so local users (both
-- columns NULL) are unaffected.
-- The saml_subject_format column records the NameID format (or the claim marker)
-- the binding was made with, so a transient/entity binding (re-issued per login)
-- can be recognized and safely re-bound to a stable identity on migration.
-- The saml_subject_pending / _format columns hold the stable subject captured
-- during a login attempt for an account that is not yet reliably bound, so an
-- administrator can promote the verified identity without looking it up. They
-- are never authoritative and never used to authorize a login.
-- Table for the user audit trail
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_email TEXT,
    action TEXT NOT NULL,
    target TEXT,
    details TEXT,
    before_value TEXT,
    after_value TEXT,
    ip_address TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
-- Security notifications needing review (generated from sensitive audit events:
-- identity overwrite/collision/merge, denied re-registration, failed login).
-- Mirrors the error_groups workflow: an open notification is acknowledged, and
-- a new occurrence of the same incident re-opens it (bumps occurrence_count).
CREATE TABLE IF NOT EXISTS security_notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT,
    actor TEXT,
    severity TEXT,
    details TEXT,
    status TEXT DEFAULT 'open',
    occurrence_count INTEGER DEFAULT 1,
    first_seen TIMESTAMP,
    last_seen TIMESTAMP,
    acknowledged_by TEXT,
    acknowledged_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_security_notif_status ON security_notifications(status, last_seen);
CREATE INDEX IF NOT EXISTS idx_security_notif_fingerprint ON security_notifications(fingerprint);
