-- ============================================================================
-- 2.0.0-rc3 migration (item 1): separate "target configuration applied" from
-- "last report result".
-- ----------------------------------------------------------------------------
-- agents.state today carries two meanings.
--  1. "a new target configuration is waiting" (pending_apply), set when a
--     configuration is published/edited/reverted/assigned;
--  2. "result of the last report" (Success / Failure), written by SendReport.
-- A node held back by a closed gate keeps reporting with its OLD MOF, and the
-- first Success report overwrote pending_apply -- so the dashboard counted a
-- node as compliant although the latest target was never served or applied.
--
-- This migration adds the deployment-status notion as its own column:
--   config_apply_state        applied | pending | failed | unknown
--   config_apply_checked_at   timestamp of the last transition
-- The value is derived from facts (applied_config_checksum vs the target) and
-- recorded in Go (see BackfillConfigApplyState and the report write path), so
-- the column is NOT backfilled here in pure SQL.
--
-- This single migration carries ALL rc3 schema changes (items 1, 6 and 8). It is
-- a NEW migration (version 3), never a modification of 0002 whose checksum is
-- stored in rc2 databases; the runner refuses to start if an applied migration's
-- checksum changes.
--
-- Note: the SQLite delta is idempotent for the schema-shaping statements. ADD
-- COLUMN adds columns that an earlier run of this migration did not create, so
-- they run once. The Go backfill (config_apply_state) runs right after Migrate
-- and is idempotent on its own.
-- ============================================================================

-- agents: deployment status (see the header comment). Default 'unknown' (no
-- configuration linked, or never reported a checksum, e.g. pre-enrolled).
ALTER TABLE agents ADD COLUMN config_apply_state TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE agents ADD COLUMN config_apply_checked_at TIMESTAMP NULL;

-- agents: served_at records when a node last downloaded its configuration
-- (item 6), so the manual-promotion undo can tell whether a node was served the
-- current version after the approval.
ALTER TABLE agents ADD COLUMN served_at TIMESTAMP NULL;

-- configuration_model: item 8 stores the SHA-256 of each MOF at publication so
-- the gate reads (currentChecksumForConfig) and the GetDscAction comparison stop
-- re-reading and re-hashing the blob on every evaluation / node poll. Nullable,
-- no default, no index (lookups go through the existing name index). Backfilled
-- in Go right after Migrate (see BackfillMofSHA256); a NULL/empty value is
-- lazily repaired on first read by currentChecksumForConfig.
ALTER TABLE configuration_model ADD COLUMN mof_sha256 TEXT NULL;

-- group_gate: item 6 manual promotion approval. A manual-mode ring that has met
-- its dependencies and observation window stays 'manual_wait' until an
-- administrator approves it; the approval is version-scoped (a newer version
-- resets it) and recorded here, distinct from the emergency forced_* columns
-- (force bypasses unmet dependencies; approval only releases a ready ring).
-- 'approval_pending' is derived (state == 'manual_wait'), not stored.
ALTER TABLE group_gate ADD COLUMN approved_version TEXT NULL;
ALTER TABLE group_gate ADD COLUMN approved_by TEXT NULL;
ALTER TABLE group_gate ADD COLUMN approved_at TIMESTAMP NULL;
ALTER TABLE group_gate ADD COLUMN approved_reason TEXT NULL;

-- configuration_repo_settings: commit whose configurations were all compiled and
-- imported. The scheduled sync compares it with the checkout, so a commit that
-- was fetched but not imported (failed compile, single-node compile) is retried.
--   NULL : not recorded yet (database that predates the column)
--   ''   : an import is owed
ALTER TABLE configuration_repo_settings ADD COLUMN last_imported_commit TEXT NULL;

-- Indexes that the SQL Server schema already has (see 0001_initial.mssql.sql).
CREATE INDEX IF NOT EXISTS idx_reports_job_id ON reports(job_id);
CREATE INDEX IF NOT EXISTS idx_configuration_model_name ON configuration_model(name);
CREATE INDEX IF NOT EXISTS idx_configuration_model_original_name ON configuration_model(original_name);
CREATE INDEX IF NOT EXISTS idx_agent_configurations_configuration_name ON agent_configurations(configuration_name);
CREATE INDEX IF NOT EXISTS idx_agents_state ON agents(state);
CREATE INDEX IF NOT EXISTS idx_modules_name ON modules(name);

-- pending_reregistrations: identity presented by a node whose re-registration
-- awaits approval. The node keeps its current identity until then. At most one
-- request per node; the latest replaces the previous one.
CREATE TABLE IF NOT EXISTS pending_reregistrations (
    agent_id TEXT NOT NULL PRIMARY KEY,
    new_agent_id TEXT NOT NULL DEFAULT '',
    node_name TEXT NOT NULL DEFAULT '',
    lcm_version TEXT NOT NULL DEFAULT '',
    registration_type TEXT NOT NULL DEFAULT '',
    certificate_thumbprint TEXT NOT NULL DEFAULT '',
    certificate_subject TEXT NOT NULL DEFAULT '',
    certificate_issuer TEXT NOT NULL DEFAULT '',
    certificate_notbefore TEXT NOT NULL DEFAULT '',
    certificate_notafter TEXT NOT NULL DEFAULT '',
    certificate_public_key TEXT NOT NULL DEFAULT '',
    certificate_key_algorithm TEXT NOT NULL DEFAULT '',
    certificate_der TEXT NOT NULL DEFAULT '',
    configuration_names TEXT NOT NULL DEFAULT '',
    ip_address TEXT NOT NULL DEFAULT '',
    requested_at TIMESTAMP NULL
);

-- Every migration stamps the recorded schema version (read by the "About" page);
-- the release workflow requires it from the highest-numbered one.
UPDATE dsc_infra_info SET db_version = '2.0.0', updated_at = CURRENT_TIMESTAMP WHERE id = 1;
