-- Table for key/value tags per agent
CREATE TABLE IF NOT EXISTS agent_tags (
    agent_id TEXT,
    tag_key TEXT NOT NULL,
    tag_value TEXT NOT NULL,
    PRIMARY KEY (agent_id, tag_key, tag_value),
    FOREIGN KEY (agent_id) REFERENCES agents(agent_id)
);

-- Table for user API tokens
CREATE TABLE IF NOT EXISTS user_api_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    token_hash TEXT NOT NULL,
    label TEXT,
    is_active BOOLEAN DEFAULT 1,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    revoked_at TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
);
-- Table for uploaded DSC modules
CREATE TABLE IF NOT EXISTS modules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    checksum TEXT NOT NULL,
    zip_blob BLOB NOT NULL,
    uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
-- Table for the DSC report history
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
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    raw_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_reports_agent_id ON reports(agent_id);
-- Table to track DSC infrastructure information (web version, db version, update date)
CREATE TABLE IF NOT EXISTS dsc_infra_info (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    web_version TEXT DEFAULT '0.0.1',
    db_version TEXT DEFAULT '0.0.4',
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
UPDATE dsc_infra_info SET db_version = '0.0.4', updated_at = CURRENT_TIMESTAMP WHERE id = 1;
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
    registered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_communication TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    has_error_last_report BOOLEAN DEFAULT 0,
    needs_recompile INTEGER DEFAULT 0,
    deleted_at TIMESTAMP NULL,
    deleted_by TEXT NULL,
    state TEXT,
    persistent INTEGER DEFAULT 0,
    reregistration_window_until TIMESTAMP NULL
);
-- Index on the certificate thumbprint: the DSC middleware compares
-- certificate_thumbprint = ? (thumbprint already lowercase) on every request,
-- the index avoids a full table scan (issue #73).
CREATE INDEX IF NOT EXISTS idx_agents_certificate_thumbprint ON agents(certificate_thumbprint);
-- Migration: add the has_error_last_report column if needed
-- Only run if the db version is earlier than 0.0.3
-- If the version was < 0.0.3, then the column is added
-- (Note: SQLite does not support IF NOT EXISTS on ALTER TABLE, so the error must be handled in code or script)
-- To be run manually or via a Go migration script:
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
    upload_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    uploaded_by TEXT NOT NULL,
    mof_file BLOB NOT NULL,
    last_usage TIMESTAMP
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
    role TEXT DEFAULT 'readonly',
    source TEXT DEFAULT 'local'
);
