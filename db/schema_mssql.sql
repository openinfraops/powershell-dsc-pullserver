-- Migration: add original_name and previous_id columns to configuration_model if table already exists
IF EXISTS (SELECT * FROM sysobjects WHERE name='configuration_model' AND xtype='U')
BEGIN
    IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'configuration_model' AND COLUMN_NAME = 'original_name')
        ALTER TABLE configuration_model ADD original_name NVARCHAR(128) NULL;
    IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'configuration_model' AND COLUMN_NAME = 'previous_id')
        ALTER TABLE configuration_model ADD previous_id INT NULL;
    -- Add FK constraint if not exists
    IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.CONSTRAINT_COLUMN_USAGE WHERE TABLE_NAME = 'configuration_model' AND COLUMN_NAME = 'previous_id')
        ALTER TABLE configuration_model ADD CONSTRAINT FK_configuration_model_previous_id FOREIGN KEY (previous_id) REFERENCES configuration_model(id);
END

IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='users' AND xtype='U')
CREATE TABLE users (
    id INT IDENTITY(1,1) PRIMARY KEY,
    first_name NVARCHAR(128) NOT NULL,
    last_name NVARCHAR(128) NOT NULL,
    email NVARCHAR(255) NOT NULL UNIQUE,
    password_hash NVARCHAR(255) NOT NULL,
    is_active BIT DEFAULT 1,
    created_at DATETIME DEFAULT GETUTCDATE(),
    last_logon_date DATETIME,
    role NVARCHAR(50) DEFAULT 'user',
    source NVARCHAR(50) DEFAULT 'local',
    saml_issuer NVARCHAR(512) NULL,
    saml_subject NVARCHAR(512) NULL,
    saml_subject_format NVARCHAR(128) NULL,
    saml_subject_pending NVARCHAR(512) NULL,
    saml_subject_pending_format NVARCHAR(128) NULL
);
-- A SAML account is bound to its immutable federated identity (IdP issuer +
-- assertion Subject/NameID), never to the mutable e-mail. The filtered unique
-- index is created by EnsureSAMLUsersSchema, which also backfills these columns
-- on an existing database (CREATE TABLE is guarded by IF NOT EXISTS, so creating
-- the index in this file would fail on the missing columns). The filtered index
-- only constrains rows that have a federated binding, so local users (both
-- columns NULL) are unaffected.

IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='audit' AND xtype='U')
CREATE TABLE audit (
    id INT IDENTITY(1,1) PRIMARY KEY,
    user_email NVARCHAR(255) NULL,
    action NVARCHAR(128) NOT NULL,
    target NVARCHAR(255) NULL,
    details NVARCHAR(MAX) NULL,
    before_value NVARCHAR(MAX) NULL,
    after_value NVARCHAR(MAX) NULL,
    ip_address NVARCHAR(45) NULL,
    created_at DATETIME DEFAULT GETUTCDATE()
);

IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='security_notifications' AND xtype='U')
CREATE TABLE security_notifications (
    id INT IDENTITY(1,1) PRIMARY KEY,
    fingerprint NVARCHAR(64) NOT NULL,
    action NVARCHAR(128) NOT NULL,
    target NVARCHAR(255) NULL,
    actor NVARCHAR(255) NULL,
    severity NVARCHAR(32) NULL,
    details NVARCHAR(MAX) NULL,
    status NVARCHAR(32) NOT NULL DEFAULT 'open',
    occurrence_count INT NOT NULL DEFAULT 1,
    first_seen DATETIME NULL,
    last_seen DATETIME NULL,
    acknowledged_by NVARCHAR(255) NULL,
    acknowledged_at DATETIME NULL,
    created_at DATETIME DEFAULT GETUTCDATE(),
    updated_at DATETIME DEFAULT GETUTCDATE()
);
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_security_notif_status' AND object_id = OBJECT_ID('security_notifications'))
    CREATE INDEX idx_security_notif_status ON security_notifications(status, last_seen);
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_security_notif_fingerprint' AND object_id = OBJECT_ID('security_notifications'))
    CREATE INDEX idx_security_notif_fingerprint ON security_notifications(fingerprint);

IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='user_api_tokens' AND xtype='U')
CREATE TABLE user_api_tokens (
    id INT IDENTITY(1,1) PRIMARY KEY,
    user_id INT NOT NULL,
    token_sha256 NVARCHAR(64) NULL,
    label NVARCHAR(255),
    is_active BIT DEFAULT 1,
    created_at DATETIME DEFAULT GETUTCDATE(),
    revoked_at DATETIME,
    FOREIGN KEY (user_id) REFERENCES users(id)
);
-- The idx_user_api_tokens_sha256 unique index is deliberately NOT created here:
-- on a pre-existing database the column token_sha256 may not exist yet (added by
-- a later release), so a guarded CREATE INDEX on an absent column would fail. It
-- is created idempotently by EnsureAPITokenSchema (runs right after this schema)
-- for both fresh and existing databases.

IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='modules' AND xtype='U')
CREATE TABLE modules (
    id INT IDENTITY(1,1) PRIMARY KEY,
    name NVARCHAR(255) NOT NULL,
    version NVARCHAR(50) NOT NULL,
    checksum NVARCHAR(255) NOT NULL,
    zip_blob VARBINARY(MAX) NOT NULL,
    uploaded_at DATETIME DEFAULT GETUTCDATE()
);

IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='reports' AND xtype='U')
CREATE TABLE reports (
    id INT IDENTITY(1,1) PRIMARY KEY,
    agent_id NVARCHAR(128),
    job_id NVARCHAR(128),
    report_format_version NVARCHAR(50),
    operation_type NVARCHAR(50),
    refresh_mode NVARCHAR(50),
    status NVARCHAR(50),
    start_time NVARCHAR(50),
    end_time NVARCHAR(50),
    reboot_requested NVARCHAR(10),
    errors NVARCHAR(MAX),           -- JSON array
    status_data NVARCHAR(MAX),      -- JSON array
    additional_data NVARCHAR(MAX),  -- JSON array
    mof_applied BIT DEFAULT 0,      -- Indicates whether a MOF has been applied (0 or 1)
    created_at DATETIME DEFAULT GETUTCDATE(),
    raw_json NVARCHAR(MAX)
);

-- For manual migration if the column does not already exist:
-- IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'reports' AND COLUMN_NAME = 'mof_applied')
--     ALTER TABLE reports ADD mof_applied BIT DEFAULT 0;
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_reports_agent_id' AND object_id = OBJECT_ID('reports'))
    CREATE INDEX idx_reports_agent_id ON reports(agent_id);

IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='error_groups' AND xtype='U')
CREATE TABLE error_groups (
    fingerprint NVARCHAR(64) PRIMARY KEY,
    category NVARCHAR(64),
    resource_type NVARCHAR(255),
    sample_message NVARCHAR(MAX),
    first_seen DATETIME,
    last_seen DATETIME,
    first_config_version NVARCHAR(255),
    status NVARCHAR(16) NOT NULL DEFAULT 'open',
    status_changed_by NVARCHAR(200),
    status_changed_at DATETIME,
    note NVARCHAR(MAX),
    last_alerted_at DATETIME,
    archived BIT NOT NULL DEFAULT 0
);

IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='error_occurrences' AND xtype='U')
CREATE TABLE error_occurrences (
    fingerprint NVARCHAR(64),
    node_id NVARCHAR(128),
    first_seen DATETIME,
    last_seen DATETIME,
    count INT NOT NULL DEFAULT 1,
    last_report_id INT,
    PRIMARY KEY (fingerprint, node_id)
);
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_error_occ_fp_lastseen' AND object_id = OBJECT_ID('error_occurrences'))
    CREATE INDEX idx_error_occ_fp_lastseen ON error_occurrences(fingerprint, last_seen);
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_error_occ_node' AND object_id = OBJECT_ID('error_occurrences'))
    CREATE INDEX idx_error_occ_node ON error_occurrences(node_id);

IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='drift_state' AND xtype='U')
CREATE TABLE drift_state (
    agent_id NVARCHAR(128) NOT NULL,
    config_checksum NVARCHAR(128) NOT NULL,
    resource_id NVARCHAR(255) NOT NULL,
    resource_name NVARCHAR(255),
    instance_name NVARCHAR(255),
    module_name NVARCHAR(255),
    config_version NVARCHAR(255),
    last_state INT NOT NULL DEFAULT -1,
    transition_count INT NOT NULL DEFAULT 0,
    first_seen DATETIME,
    last_seen DATETIME,
    last_flip DATETIME,
    PRIMARY KEY (agent_id, config_checksum, resource_id)
);
IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='drift_events' AND xtype='U')
CREATE TABLE drift_events (
    id INT IDENTITY(1,1) PRIMARY KEY,
    agent_id NVARCHAR(128) NOT NULL,
    config_checksum NVARCHAR(128) NOT NULL,
    config_version NVARCHAR(255),
    resource_id NVARCHAR(255) NOT NULL,
    resource_name NVARCHAR(255),
    instance_name NVARCHAR(255),
    module_name NVARCHAR(255),
    drift_type NVARCHAR(32),
    transition_count INT NOT NULL DEFAULT 0,
    status NVARCHAR(16) NOT NULL DEFAULT 'open',
    first_seen DATETIME,
    last_seen DATETIME,
    last_alerted_at DATETIME,
    CONSTRAINT ux_drift_events UNIQUE (agent_id, config_checksum, resource_id)
);
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_drift_events_status' AND object_id = OBJECT_ID('drift_events'))
    CREATE INDEX idx_drift_events_status ON drift_events(status, last_seen);

IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='dsc_infra_info' AND xtype='U')
CREATE TABLE dsc_infra_info (
    id INT PRIMARY KEY CHECK (id = 1),
    web_version NVARCHAR(20) DEFAULT '0.0.1',
    db_version NVARCHAR(20) DEFAULT '1.17.0',
    latest_release NVARCHAR(50) NULL,
    latest_release_url NVARCHAR(255) NULL,
    update_available BIT DEFAULT 0,
    release_check_ok BIT DEFAULT 0,
    release_checked_at DATETIME NULL,
    updated_at DATETIME DEFAULT GETUTCDATE()
);
IF NOT EXISTS (SELECT 1 FROM dsc_infra_info WHERE id = 1)
    INSERT INTO dsc_infra_info (id, web_version, db_version, updated_at) VALUES (1, '0.0.1', '1.17.0', GETUTCDATE());
-- Raise db_version (read by the "About" page) even on an existing database,
-- as schema_sqlite.sql does at startup.
UPDATE dsc_infra_info SET db_version = '1.17.0', updated_at = GETUTCDATE() WHERE id = 1;

IF EXISTS (SELECT * FROM sysobjects WHERE name='dsc_infra_info' AND xtype='U')
BEGIN
    IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_infra_info' AND COLUMN_NAME = 'latest_release')
        ALTER TABLE dsc_infra_info ADD latest_release NVARCHAR(50) NULL;
    IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_infra_info' AND COLUMN_NAME = 'latest_release_url')
        ALTER TABLE dsc_infra_info ADD latest_release_url NVARCHAR(255) NULL;
    IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_infra_info' AND COLUMN_NAME = 'update_available')
        ALTER TABLE dsc_infra_info ADD update_available BIT DEFAULT 0;
    IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_infra_info' AND COLUMN_NAME = 'release_check_ok')
        ALTER TABLE dsc_infra_info ADD release_check_ok BIT DEFAULT 0;
    IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_infra_info' AND COLUMN_NAME = 'release_checked_at')
        ALTER TABLE dsc_infra_info ADD release_checked_at DATETIME NULL;
END

IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='scheduler_tasks' AND xtype='U')
CREATE TABLE scheduler_tasks (
    task_name NVARCHAR(64) PRIMARY KEY,
    display_name NVARCHAR(128) NOT NULL,
    next_run_at DATETIME NULL,
    last_run_at DATETIME NULL,
    last_status NVARCHAR(32) NOT NULL DEFAULT 'idle',
    last_message NVARCHAR(512) NULL,
    updated_at DATETIME NOT NULL DEFAULT GETUTCDATE()
);

IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='configuration_repo_settings' AND xtype='U')
CREATE TABLE configuration_repo_settings (
    id INT PRIMARY KEY CHECK (id = 1),
    enabled BIT NOT NULL DEFAULT 0,
    repository_url NVARCHAR(2048) NOT NULL DEFAULT '',
    branch NVARCHAR(255) NOT NULL DEFAULT 'main',
    checkout_directory NVARCHAR(1024) NOT NULL DEFAULT 'data/configuration-repository',
    compiler_script NVARCHAR(1024) NOT NULL DEFAULT 'scripts/Compile-Configurations.ps1',
    powershell_executable NVARCHAR(255) NOT NULL DEFAULT 'pwsh',
    repository_username NVARCHAR(255) NOT NULL DEFAULT '',
    repository_password NVARCHAR(2048) NOT NULL DEFAULT '',
    sync_interval_mins INT NOT NULL DEFAULT 60,
    compile_on_node_registration BIT NOT NULL DEFAULT 0,
    legacy_imported BIT NOT NULL DEFAULT 0,
    updated_at DATETIME NOT NULL DEFAULT GETUTCDATE()
);
IF NOT EXISTS (SELECT 1 FROM configuration_repo_settings WHERE id = 1)
    INSERT INTO configuration_repo_settings (id) VALUES (1);

IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='dsc_settings' AND xtype='U')
CREATE TABLE dsc_settings (
    id INT PRIMARY KEY CHECK (id = 1),
    certificate_rotation_enabled BIT NOT NULL DEFAULT 0,
    certificate_renewal_days INT NOT NULL DEFAULT 30,
    legacy_imported BIT NOT NULL DEFAULT 0,
    reregistration_mode NVARCHAR(20) NOT NULL DEFAULT 'deny',
    ephemeral_reregistration_mode NVARCHAR(20) NOT NULL DEFAULT 'approval',
    default_persistent BIT NOT NULL DEFAULT 1,
    persistent_name_regex NVARCHAR(500) NULL,
    non_persistent_name_regex NVARCHAR(500) NULL,
    drift_enabled BIT NULL,
    drift_detection_interval_mins INT NULL,
    drift_transition_threshold INT NULL,
    drift_period_hours INT NULL,
    drift_alert_repeat_minutes INT NULL,
    drift_max_resources_per_report INT NULL,
    registration_validation_mode NVARCHAR(20) NOT NULL DEFAULT 'strict',
    group_deployment_enabled BIT NOT NULL DEFAULT 0,
    config_revision INT NOT NULL DEFAULT 0,
    updated_at DATETIME NOT NULL DEFAULT GETUTCDATE()
);
IF NOT EXISTS (SELECT 1 FROM dsc_settings WHERE id = 1)
    INSERT INTO dsc_settings (id, certificate_rotation_enabled, certificate_renewal_days, legacy_imported) VALUES (1, 0, 30, 1);

IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='scheduler_task_runs' AND xtype='U')
CREATE TABLE scheduler_task_runs (
    id INT IDENTITY(1,1) PRIMARY KEY,
    task_name NVARCHAR(64) NOT NULL,
    started_at DATETIME NOT NULL,
    finished_at DATETIME NULL,
    status NVARCHAR(32) NOT NULL,
    message NVARCHAR(512) NULL,
    trigger_source NVARCHAR(32) NOT NULL,
    created_at DATETIME NOT NULL DEFAULT GETUTCDATE()
);

IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_scheduler_runs_task_started' AND object_id = OBJECT_ID('scheduler_task_runs'))
    CREATE INDEX idx_scheduler_runs_task_started ON scheduler_task_runs(task_name, started_at DESC);

-- To update version:
-- UPDATE dsc_infra_info SET db_version = '1.1.3p2', updated_at = GETUTCDATE() WHERE id = 1;

IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='agents' AND xtype='U')
CREATE TABLE agents (
    agent_id NVARCHAR(128) PRIMARY KEY,
    node_name NVARCHAR(128),
    lcm_version NVARCHAR(50) NULL,
    registration_type NVARCHAR(50) NULL,
    certificate_thumbprint NVARCHAR(128) NULL,
    certificate_subject NVARCHAR(255) NULL,
    certificate_issuer NVARCHAR(255) NULL,
    certificate_notbefore NVARCHAR(50) NULL,
    certificate_notafter NVARCHAR(50) NULL,
    certificate_public_key NVARCHAR(MAX) NULL,
    certificate_key_algorithm NVARCHAR(16) NULL,
    certificate_der NVARCHAR(MAX) NULL,
    registered_at DATETIME DEFAULT GETUTCDATE(),
    last_communication DATETIME DEFAULT GETUTCDATE(),
    needs_recompile BIT NOT NULL DEFAULT 0,
    force_cert_rotation BIT NOT NULL DEFAULT 0,
    deleted_at DATETIME NULL,
    deleted_by NVARCHAR(200) NULL,
    state NVARCHAR(50),
    has_error_last_report BIT DEFAULT 0,
    reboot_pending BIT NOT NULL DEFAULT 0,
    reboot_pending_since DATETIME NULL,
    reboot_requested_by NVARCHAR(200) NULL,
    reboot_loop BIT NOT NULL DEFAULT 0,
    reboot_request_count INT NOT NULL DEFAULT 0,
    persistent BIT NOT NULL DEFAULT 0,
    reregistration_window_until DATETIME NULL,
    maintenance BIT NOT NULL DEFAULT 0,
    maintenance_reason NVARCHAR(500) NULL,
    maintenance_since DATETIME NULL,
    served_config_name NVARCHAR(255) NULL,
    served_config_checksum NVARCHAR(128) NULL,
    applied_config_name NVARCHAR(255) NULL,
    applied_config_checksum NVARCHAR(128) NULL,
    applied_at DATETIME NULL
);

IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='agent_configurations' AND xtype='U')
CREATE TABLE agent_configurations (
    agent_id NVARCHAR(128),
    configuration_name NVARCHAR(128),
    PRIMARY KEY (agent_id, configuration_name),
    FOREIGN KEY (agent_id) REFERENCES agents(agent_id)
);

IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='agent_ips' AND xtype='U')
CREATE TABLE agent_ips (
    agent_id NVARCHAR(128),
    ip_address NVARCHAR(45),
    PRIMARY KEY (agent_id, ip_address),
    FOREIGN KEY (agent_id) REFERENCES agents(agent_id)
);

IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='properties' AND xtype='U')
CREATE TABLE properties (
    id INT IDENTITY(1,1) PRIMARY KEY,
    name NVARCHAR(128) NOT NULL UNIQUE,
    description NVARCHAR(255),
    priority INT DEFAULT 0
);

IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='node_properties' AND xtype='U')
CREATE TABLE node_properties (
    node_id NVARCHAR(128) NOT NULL,
    property_id INT NOT NULL,
    value NVARCHAR(255),
    PRIMARY KEY (node_id, property_id),
    FOREIGN KEY (property_id) REFERENCES properties(id)
);

IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='configuration_model' AND xtype='U')
CREATE TABLE configuration_model (
    id INT IDENTITY(1,1) PRIMARY KEY,
    name NVARCHAR(128) NOT NULL,
    original_name NVARCHAR(128) NULL,
    previous_id INT NULL,
    upload_date DATETIME DEFAULT GETUTCDATE(),
    uploaded_by NVARCHAR(128) NOT NULL,
    mof_file VARBINARY(MAX) NOT NULL,
    last_usage DATETIME,
    FOREIGN KEY (previous_id) REFERENCES configuration_model(id)
);

IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='agent_tags' AND xtype='U')
CREATE TABLE agent_tags (
    agent_id NVARCHAR(128) NOT NULL,
    tag_key NVARCHAR(128) NOT NULL,
    tag_value NVARCHAR(255) NOT NULL,
    PRIMARY KEY (agent_id, tag_key, tag_value),
    FOREIGN KEY (agent_id) REFERENCES agents(agent_id)
);

-- Deployment groups (rings). A managed node belongs to exactly one effective
-- group: a forced assignment (agent_group_assignments) if set, otherwise the
-- first matching membership rule (group_rules).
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

-- Progressive rollout: append-only gate event history.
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


-- Recommended indexes for performance
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_configuration_model_name' AND object_id = OBJECT_ID('configuration_model'))
    CREATE INDEX idx_configuration_model_name ON configuration_model(name);

IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_configuration_model_original_name' AND object_id = OBJECT_ID('configuration_model'))
    CREATE INDEX idx_configuration_model_original_name ON configuration_model(original_name);

IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_agent_configurations_configuration_name' AND object_id = OBJECT_ID('agent_configurations'))
    CREATE INDEX idx_agent_configurations_configuration_name ON agent_configurations(configuration_name);

IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_agents_state' AND object_id = OBJECT_ID('agents'))
    CREATE INDEX idx_agents_state ON agents(state);

-- Index on the certificate thumbprint: the DSC middleware compares
-- certificate_thumbprint = ? (thumbprint already lowercased) on each request,
-- the index avoids a full table scan (issue #73).
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_agents_certificate_thumbprint' AND object_id = OBJECT_ID('agents'))
    CREATE INDEX idx_agents_certificate_thumbprint ON agents(certificate_thumbprint);

IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_reports_job_id' AND object_id = OBJECT_ID('reports'))
    CREATE INDEX idx_reports_job_id ON reports(job_id);

IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_modules_name' AND object_id = OBJECT_ID('modules'))
    CREATE INDEX idx_modules_name ON modules(name);