# Database Schema Reference

This page documents the database schema for the DSC Pull Server. The same data model is supported on both backends (SQLite and MSSQL); the canonical definitions are the embedded migration files in `internal/store/migrations/`. The migration runner (`db.Migrate`) is the single source of truth for the schema: it applies the ordered migration list (`0001` to `0007` in 2.0.1), each with a SQLite and an MSSQL variant. Use this reference to understand the data model — for the authoritative DDL always refer to the migrations. The runner also maintains its own `schema_migrations` bookkeeping table (applied migration versions and their checksums); it is not part of the data model and is not described here.

## Supported Databases & Migration Files

| Backend | Migration files | Notes |
|---------|-----------------|-------|
| SQLite  | `internal/store/migrations/0001_initial.sqlite.sql`, `0002_v2_0_0.sqlite.sql`, `0003_v2_0_0_config_apply_state.sqlite.sql`, `0004_v2_0_0_user_sessions.sqlite.sql`, `0005_v2_0_0_approved_members.sqlite.sql`, `0006_v2_0_1.sqlite.sql`, `0007_v2_0_1_mof_commit.sqlite.sql`, `0008_v2_0_1_status_indexes.sqlite.sql`, `0009_v2_0_1_node_identity.sqlite.sql`, `0010_v2_0_1_console_release.sqlite.sql`, `0011_v2_0_2_reencrypted_version.sqlite.sql`, `0012_v2_0_2_reenroll_trashed.sqlite.sql` | Uses `TEXT`/`INTEGER`/`TIMESTAMP`/`BLOB`, `AUTOINCREMENT`, `CURRENT_TIMESTAMP`. |
| MSSQL   | `internal/store/migrations/0001_initial.mssql.sql`, `0002_v2_0_0.mssql.sql`, `0003_v2_0_0_config_apply_state.mssql.sql`, `0004_v2_0_0_user_sessions.mssql.sql`, `0005_v2_0_0_approved_members.mssql.sql`, `0006_v2_0_1.mssql.sql`, `0007_v2_0_1_mof_commit.mssql.sql`, `0008_v2_0_1_status_indexes.mssql.sql`, `0009_v2_0_1_node_identity.mssql.sql`, `0010_v2_0_1_console_release.mssql.sql`, `0011_v2_0_2_reencrypted_version.mssql.sql`, `0012_v2_0_2_reenroll_trashed.mssql.sql` | Uses `NVARCHAR`/`INT IDENTITY`/`BIT`/`DATETIME`/`VARBINARY(MAX)`, `GETDATE()`. |

> Type mapping (SQLite → MSSQL): `TEXT`→`NVARCHAR`, `INTEGER`→`INT`, `BOOLEAN`→`BIT`, `TIMESTAMP`→`DATETIME`, `BLOB`→`VARBINARY(MAX)`, auto-increment `INTEGER PRIMARY KEY AUTOINCREMENT`→`INT IDENTITY(1,1) PRIMARY KEY`.

---

## Tables

### `users`
User accounts for the web/API authentication.

| Column           | Type    | Description                          |
|------------------|---------|--------------------------------------|
| id               | INTEGER | PK, auto-increment                  |
| first_name       | TEXT    | First name                          |
| last_name        | TEXT    | Last name                           |
| email            | TEXT    | Unique email (login)                |
| password_hash    | TEXT    | Bcrypt password hash                |
| is_active        | BOOLEAN | Active flag (default 1)             |
| created_at       | TIMESTAMP | Creation timestamp (default now)  |
| last_logon_date  | TIMESTAMP | Last successful login (nullable)  |
| role             | TEXT    | `admin` or `user` (default `user`)  |
| source           | TEXT    | `local` or `saml` (default `local`) |
| saml_issuer      | TEXT    | IdP issuer for a SAML account (nullable). |
| saml_subject     | TEXT    | Stable federated identity (NameID / `user_mapping.subject`) for a SAML account (nullable). |
| saml_subject_format | TEXT | NameID format used to bind the account (nullable). |
| saml_subject_pending | TEXT | Pending SAML subject awaiting binding (v2.0.0; nullable). |
| saml_subject_pending_format | TEXT | NameID format of the pending subject (v2.0.0; nullable). |

Index (MSSQL): `idx_users_saml_federation` (unique, filtered on non-NULL) on
(`saml_issuer`, `saml_subject`) — a SAML account is bound to its immutable
federated identity, never to a mutable e-mail. Local users (both NULL) are
unaffected.

### `authentication_settings`
**v2.0.3.** The rules for the passwords of the local accounts and the limits on the failed sign-ins, one row (`id` = 1, migration `0013`). They apply when a password is set.

| Column | Type | Description |
|---|---|---|
| id | INTEGER | PK, always 1 |
| password_min_length | INTEGER | Minimum number of characters, 8 to 30 (default 12) |
| password_require_upper | BOOLEAN | An upper case letter is needed (default 0) |
| password_require_lower | BOOLEAN | A lower case letter is needed (default 0) |
| password_require_digit | BOOLEAN | A digit is needed (default 0) |
| password_require_special | BOOLEAN | A character that is neither a letter nor a digit is needed (default 0) |
| password_refuse_personal | BOOLEAN | The password must not contain the names or the e-mail of the user (default 1) |
| password_history | INTEGER | Previous passwords that cannot be used again, 0 to 24 (default 0). Migration `0014` |
| password_max_age_days | INTEGER | Maximum age of a password, 0 to 3650, 0 for no limit (default 0). Migration `0014` |
| password_change_at_first_sign_in | BOOLEAN | A password chosen by an administrator must be changed (default 1). Migration `0014` |
| login_max_attempts | INTEGER | Failed sign-ins from one address on one account before a block (default 5). Migration `0014` |
| login_max_attempts_per_address | INTEGER | Failed sign-ins from one address on all accounts before a block (default 20). Migration `0014` |
| login_window_minutes | INTEGER | Time during which a failure counts (default 15). Migration `0014` |
| api_token_max_days | INTEGER | Longest lifetime of a new API token, 1 to 365 (default 365). Migration `0015` |

### `password_history`
**v2.0.3.** The previous passwords of the local accounts, hashes only (migration `0014`). Empty while `password_history` is 0 in the settings.

| Column | Type | Description |
|---|---|---|
| id | INTEGER | PK |
| user_id | INTEGER | Account |
| password_hash | TEXT | bcrypt hash |
| replaced_at | TIMESTAMP | When this password was replaced |

### `user_api_tokens`
API tokens used for programmatic access (stored as a hash, not plaintext).

| Column       | Type    | Description                          |
|--------------|---------|--------------------------------------|
| id           | INTEGER | PK, auto-increment                  |
| user_id      | INTEGER | FK → `users.id`                     |
| token_hash   | TEXT    | Legacy bcrypt hash (dormant; no longer used for verification, retained for historical rows and kept NOT NULL for schema stability) |
| token_sha256 | TEXT    | SHA-256 digest of the token, verified via a single indexed lookup (nullable; the column is added by the v1.12 migration) |
| label        | TEXT    | Human-readable label (nullable)     |
| is_active    | BOOLEAN | Active flag (default 1)             |
| created_at   | TIMESTAMP | Creation timestamp (default now)  |
| revoked_at   | TIMESTAMP | Revocation timestamp (nullable)   |
| expires_at   | TIMESTAMP | End of the token. Without a date, the token is refused. Migration `0015` |
| last_used_at | TIMESTAMP | Last use, written at most once per hour (nullable). Migration `0015` |

> **Verification (v1.16).** Tokens are verified only by the indexed `token_sha256` lookup. Any token that still has a `NULL` `token_sha256` (created before v1.12 and never re-verified) is revoked on startup by `RevokeLegacyAPITokens`; the legacy bcrypt `token_hash` path was retired.

### `user_sessions`
**v2.0.0-rc4.** Open console sessions, one row per login (migration `0004`). A console token whose row is gone is refused.

| Column | Type | Description |
|---|---|---|
| id | TEXT | PK, random; the `sid` claim of the token |
| user_id | INTEGER | FK → `users.id` |
| created_at | TIMESTAMP | Login (UTC) |
| expires_at | TIMESTAMP | Absolute end (`session_max_hours`), UTC; older rows are removed at the next login |

### `agents`
DSC nodes (agents). Also stores the node certificate used for client-cert authentication.

| Column                    | Type    | Description                              |
|---------------------------|---------|------------------------------------------|
| agent_id                  | TEXT    | PK, agent/registration identifier (GUID) |
| internal_dsc_id           | TEXT    | **v2.0.1.** Random UUID that never changes, even when `agent_id` does. Filled by the database (trigger on SQLite, default value on SQL Server). |
| node_name                 | TEXT    | Node name                                |
| lcm_version               | TEXT    | LCM version                              |
| registration_type         | TEXT    | Registration message type                |
| certificate_thumbprint    | TEXT    | SHA-1 thumbprint of the node cert        |
| certificate_subject       | TEXT    | Certificate subject                      |
| certificate_issuer        | TEXT    | Certificate issuer                       |
| certificate_notbefore     | TEXT    | Certificate validity start (raw)         |
| certificate_notafter      | TEXT    | Certificate validity end (raw)           |
| certificate_public_key    | TEXT    | Node cert public key, PEM `PUBLIC KEY` (nullable). Captured from the presented mTLS client cert at registration, and from the `CertificateInformation.PublicKey` field on `CertificateRotation`. Informational only — **not** the encryption path. |
| certificate_key_algorithm | TEXT    | Node cert public-key algorithm: `RSA`/`ECDSA`/`Ed25519` (nullable). `RSA` supports direct encryption; `ECDSA` would require key agreement (ECDH). |
| certificate_der           | TEXT    | Full **DER** of the node cert, base64-encoded (nullable). Captured from the presented mTLS client cert at registration/re-registration, and **resynchronized** whenever the node next contacts the server presenting its current certificate. Consumed at compile time to encrypt the `[PSCredential]` in the MOF: the compiler writes a temporary `.cer` and passes it as `CertificateFile` via `-ConfigurationData`. Compared (`sha1(der)` vs `certificate_thumbprint`) for freshness — after a forced `CertificateRotation` the DER is briefly stale (the TLS cert presented is the old one), so the credential is skipped until the node's next contact presents the new certificate. |
| registered_at             | TIMESTAMP | Registration timestamp (default now)  |
| last_communication        | TIMESTAMP | Last check-in timestamp (default now) |
| has_error_last_report     | BOOLEAN | Whether the last report had errors       |
| needs_recompile           | BOOLEAN | Whether the node needs recompilation     |
| force_cert_rotation       | BOOLEAN | Admin-requested ASAP certificate renewal (default 0); cleared on successful rotation |
| deleted_at                | TIMESTAMP | Soft-delete timestamp (nullable)      |
| deleted_by                | TEXT    | Who soft-deleted the agent (nullable)    |
| state                     | TEXT    | `success`/`failure`/`pending_apply`/...  |
| config_apply_state        | TEXT    | **v2.0.0-rc3.** Deployment status of the node relative to the **current target** configuration: `applied` | `pending` | `failed` | `unknown`. Kept **separate** from `state` (the last report result). `pending` covers a target that exists but has not been reported applied — not served, served but not applied, still on the previous version, or held by a closed gate / quarantine. |
| config_apply_checked_at   | TIMESTAMP | **v2.0.0-rc3.** Timestamp (UTC) of the last `config_apply_state` transition (shown as "pending since"). Nullable. |
| effective_group_id        | INTEGER | Cached deployment ring id (nullable). Resolved from the membership rules (or a forced assignment); lets the pull path read the ring as a single column instead of re-evaluating rules. `NULL` = no real ring (orphan or quarantine). |
| quarantined               | INTEGER | **R3.** `1` = the node has **no tag** and must not be served a configuration (built-in Quarantine ring, id `-1`). Set at registration for a tagless node and by the monitor; cleared once an admin adds a tag that matches a rule or forces the node into a ring. `0` = not quarantined. |
| maintenance               | INTEGER | **v2.0.0.** `1` = node is in a maintenance window: it keeps what it has, is never given an update, and is excluded from the gate's validated/missing counts. |
| maintenance_reason        | TEXT    | Reason for the maintenance window (nullable). |
| maintenance_since         | TIMESTAMP | When maintenance started (nullable). |
| served_config_name        | TEXT    | Name of the configuration currently served to the node (nullable). |
| served_config_checksum    | TEXT    | Checksum of the served configuration (nullable). |
| reencrypted_checksum      | TEXT    | **v2.0.2.** Checksum of the version that the node runs, encrypted for its new certificate (nullable). The node can get it while its ring is closed. |
| reencrypted_from          | TEXT    | **v2.0.2.** Checksum of the MOF that the node ran when that one was compiled (nullable). |
| reencrypted_thumbprint    | TEXT    | **v2.0.2.** Certificate that it is encrypted for (nullable). |
| served_at                 | TIMESTAMP | **v2.0.0-rc3.** When the node was last served its configuration. Used by the manual-promotion undo (item 6) to tell whether a node was served the current version **after** an approval (nullable). |
| applied_config_name       | TEXT    | Name of the configuration the node last reported as applied (nullable). |
| applied_config_checksum   | TEXT    | Checksum of the applied configuration (nullable). |
| applied_at                | TIMESTAMP | When the node last applied a configuration (nullable). |
| persistent                | INTEGER | `1` = persistent node, subject to `reregistration_mode`; `0` = ephemeral, subject to `ephemeral_reregistration_mode`. A new node follows `default_persistent`. |
| reregistration_window_until | TIMESTAMP | End of the re-registration window opened by an admin, used by the `window` mode (nullable). |
| reboot_pending            | INTEGER | `1` = the last report asked for a reboot. |
| reboot_pending_since      | TIMESTAMP | First report of the current streak (nullable). |
| reboot_requested_by       | TEXT    | Last resource that asked for a reboot (nullable). |
| reboot_request_count      | INTEGER | Consecutive reports that asked for a reboot. |
| reboot_loop               | INTEGER | `1` = the node is stuck in a reboot loop. |

Indexes (MSSQL): `idx_agents_state` on `state`; `idx_agents_certificate_thumbprint` on `certificate_thumbprint` (serves the DSC client-cert middleware lookup `WHERE certificate_thumbprint = ?`); `idx_agents_effective_group` on `effective_group_id` (v2.0.0); `idx_agents_node_name` on `node_name` (v2.0.0); `idx_agents_agent_id_nocase` (unique, case-insensitive) on `agent_id` (v2.0.0).

### `agent_tags`
Key/value tags attached to an agent.

| Column     | Type    | Description             |
|------------|---------|--------------------------|
| agent_id   | TEXT    | FK → `agents.agent_id`  |
| tag_key    | TEXT    | Tag key                 |
| tag_value  | TEXT    | Tag value               |

PK = (`agent_id`, `tag_key`, `tag_value`).

### `agent_configurations`
Which configuration names are assigned to an agent.

| Column             | Type | Description            |
|--------------------|------|-------------------------|
| agent_id           | TEXT | FK → `agents.agent_id` |
| configuration_name | TEXT | Configuration name     |

PK = (`agent_id`, `configuration_name`). Index (MSSQL): `idx_agent_configurations_configuration_name` on `configuration_name`.

### `agent_ips`
IP addresses observed for an agent.

| Column     | Type | Description            |
|------------|------|-------------------------|
| agent_id   | TEXT | FK → `agents.agent_id` |
| ip_address | TEXT | IP address             |

PK = (`agent_id`, `ip_address`).

### `configuration_model`
Versioned MOF configuration files.

| Column         | Type      | Description                                  |
|----------------|-----------|----------------------------------------------|
| id             | INTEGER   | PK, auto-increment                          |
| name           | TEXT      | Configuration name                          |
| original_name  | TEXT      | Original name when versioned (nullable)     |
| previous_id    | INTEGER   | FK → `configuration_model.id` (nullable)    |
| upload_date    | TIMESTAMP | Upload timestamp (default now)              |
| uploaded_by    | TEXT      | User who uploaded (not null)                |
| mof_file       | BLOB      | MOF content                                 |
| mof_sha256     | TEXT      | **v2.0.0-rc3.** Uppercase SHA-256 of `mof_file`, computed once at publication (migration `0003`) so the rollout gate and `GetDscAction` compare against the stored hash instead of re-reading/re-hashing the blob. Nullable, no default, no index; backfilled in Go at startup (idempotent), a NULL/empty value is lazily repaired on first read. |
| source_commit  | TEXT      | **v2.0.1.** Commit of the configuration repository that the MOF was compiled from. `NULL`: sent by hand, or not known |
| last_usage     | TIMESTAMP | Last time a node used the MOF (nullable). Precise to one hour: it is written again only when it is more than one hour old. |

Indexes (MSSQL): `idx_configuration_model_name` on `name`, `idx_configuration_model_original_name` on `original_name`.

### `reports`
DSC compliance reports sent by nodes.

| Column                | Type     | Description                       |
|-----------------------|----------|-----------------------------------|
| id                    | INTEGER  | PK, auto-increment               |
| agent_id              | TEXT     | Agent that sent the report       |
| job_id                | TEXT     | DSC job identifier               |
| report_format_version | TEXT     | Report format version            |
| operation_type        | TEXT     | Operation type                   |
| refresh_mode          | TEXT     | Refresh mode                     |
| status                | TEXT     | Report status                    |
| start_time            | TEXT     | Operation start time             |
| end_time              | TEXT     | Operation end time               |
| reboot_requested      | TEXT     | Whether a reboot was requested   |
| errors                | TEXT     | JSON array of errors             |
| status_data           | TEXT     | JSON array of status data        |
| additional_data       | TEXT     | JSON array of additional data    |
| mof_applied           | BOOLEAN  | Whether a MOF was applied        |
| created_at            | TIMESTAMP | Report timestamp (default now) |
| raw_json              | TEXT     | Original raw report JSON         |

Indexes: `idx_reports_agent_applied` on `(agent_id, mof_applied, id)`; `idx_reports_agent_created` on `(agent_id, created_at)`; (MSSQL) `idx_reports_job_id` on `job_id`.

### `modules`
Uploaded PowerShell resource modules.

| Column      | Type    | Description                 |
|-------------|---------|-----------------------------|
| id          | INTEGER | PK, auto-increment         |
| name        | TEXT    | Module name                |
| version     | TEXT    | Module version             |
| checksum    | TEXT    | Content checksum           |
| zip_blob    | BLOB    | Module package (zip)       |
| uploaded_at | TIMESTAMP | Upload timestamp (default now) |

Index (MSSQL): `idx_modules_name` on `name`.

### `properties`
Custom, user-defined properties.

| Column      | Type    | Description              |
|-------------|---------|--------------------------|
| id          | INTEGER | PK, auto-increment      |
| name        | TEXT    | Unique property name    |
| description | TEXT    | Description             |
| priority    | INTEGER | Priority (default 0)    |

### `node_properties`
Property values per node.

| Column      | Type    | Description                     |
|-------------|---------|---------------------------------|
| node_id     | TEXT    | Node identifier                 |
| property_id | INTEGER | FK → `properties.id`            |
| value       | TEXT    | Property value                  |

PK = (`node_id`, `property_id`).

### `error_groups`
A distinct DSC report error, identified by a normalized fingerprint so repeated occurrences of the same root problem collapse into a single tracked group. Populated in the same transaction as the report ingest; updated by the error-detection task.

| Column               | Type      | Description                              |
|----------------------|-----------|-------------------------------------------|
| fingerprint          | TEXT      | PK. First 8 bytes of SHA-256 of `resourceType | normalized message`. |
| category             | TEXT      | Detected category (e.g. `access_denied`, `module_missing`, `unknown`). |
| resource_type        | TEXT      | Resource type that produced the error.    |
| sample_message       | TEXT      | Truncated (2048 bytes) sample of the error message. |
| first_seen           | TIMESTAMP | First time the error group was seen.      |
| last_seen            | TIMESTAMP | Most recent occurrence.                   |
| first_config_version | TEXT      | Configuration version of the first occurrence. |
| status               | TEXT      | Triage state: `open` (default), `known`, `resolved`. |
| status_changed_by    | TEXT      | Email of the user who last changed the status. |
| status_changed_at    | TIMESTAMP | When the status was last changed.         |
| note                 | TEXT      | Admin note attached to the group.         |
| last_alerted_at      | TIMESTAMP | Last time the group was alerted (repeat-delay dedup). |
| archived             | INTEGER   | `1` = hidden from the default views (default 0). |

### `error_occurrences`
Per-node counters for a group, updated in place. One row per (`fingerprint`, `node_id`) pair.

| Column         | Type      | Description                  |
|----------------|-----------|------------------------------|
| fingerprint    | TEXT      | FK → `error_groups.fingerprint`. |
| node_id        | TEXT      | Affected node identifier.    |
| first_seen     | TIMESTAMP | First time this node reported the error. |
| last_seen      | TIMESTAMP | Most recent occurrence on this node. |
| count          | INTEGER   | Number of occurrences on this node (default 1). |
| last_report_id | INTEGER   | Id of the most recent report. |

PK = (`fingerprint`, `node_id`). Indexes: `idx_error_occ_fp_lastseen` on (`fingerprint`, `last_seen`); `idx_error_occ_node` on `node_id`.

### `drift_state`
Tracks the last observed state of each resource under a configuration, so that state transitions (drift) can be detected incrementally per report. One row per (agent, config checksum, resource).

| Column            | Type      | Description                        |
|-------------------|-----------|-----------------------------------|
| agent_id          | TEXT      | Affected node.                    |
| config_checksum   | TEXT      | Checksum of the configuration.    |
| resource_id       | TEXT      | Resource identifier.              |
| resource_name     | TEXT      | Resource name (nullable).         |
| instance_name     | TEXT      | Instance name (nullable).         |
| module_name       | TEXT      | Resource module (nullable).       |
| config_version    | TEXT      | Configuration version (nullable). |
| last_state        | INTEGER   | Last observed state (default `-1`). |
| transition_count  | INTEGER   | Number of state transitions (default 0). |
| first_seen        | TIMESTAMP | First time seen (nullable).       |
| last_seen         | TIMESTAMP | Most recent time seen (nullable). |
| last_flip         | TIMESTAMP | Time of the last transition (nullable). |

PK = (`agent_id`, `config_checksum`, `resource_id`).

### `drift_events`
Detected configuration drift events (a resource drifting under an unchanged configuration). One row per (agent, config checksum, resource).

| Column            | Type      | Description                        |
|-------------------|-----------|-----------------------------------|
| id                | INTEGER   | PK, auto-increment                |
| agent_id          | TEXT      | Affected node.                    |
| config_checksum   | TEXT      | Checksum of the configuration.    |
| config_version    | TEXT      | Configuration version (nullable). |
| resource_id       | TEXT      | Resource identifier.              |
| resource_name     | TEXT      | Resource name (nullable).         |
| instance_name     | TEXT      | Instance name (nullable).         |
| module_name       | TEXT      | Resource module (nullable).       |
| drift_type        | TEXT      | Drift classification (nullable).  |
| transition_count  | INTEGER   | Number of transitions (default 0).|
| status            | TEXT      | `open` (default), `resolved`.     |
| first_seen        | TIMESTAMP | First time seen (nullable).       |
| last_seen         | TIMESTAMP | Most recent time seen (nullable). |
| last_alerted_at   | TIMESTAMP | Last time alerted (nullable).     |

Unique (`agent_id`, `config_checksum`, `resource_id`). Index: `idx_drift_events_status` on (`status`, `last_seen`).

### `audit`
Append-only audit trail. Every administrative / security-relevant event is written here by `db.InsertAudit(...)` / `db.InsertAuditBeforeAfter(...)`; the table is protected by triggers that reject `UPDATE`/`DELETE`.

| Column        | Type      | Description                       |
|---------------|-----------|-----------------------------------|
| id            | INTEGER   | PK, auto-increment                |
| user_email    | TEXT      | Actor email (nullable; empty for system/node actions). |
| action        | TEXT      | Action type (`create`, `update`, `delete`, `login`, `tag.set`, `agent.overwrite`, `rollout.gate.force`, …). |
| target        | TEXT      | Object type the action applies to (`user`, `module`, `agent`, `group`, `saml_config`, …). |
| details       | TEXT      | Human-readable description.       |
| before_value  | TEXT      | Previous value of the changed field (nullable). |
| after_value   | TEXT      | New value of the changed field (nullable). |
| ip_address    | TEXT      | Source IP of the caller (nullable). |
| created_at    | TIMESTAMP | Event timestamp (default now).    |

The table is **immutable**: SQLite `BEFORE UPDATE`/`DELETE` triggers raise `ABORT`, and MSSQL `INSTEAD OF UPDATE`/`DELETE` triggers raise an error. See [Audit](Audit.md).

### `security_notifications`
Security notifications needing review, generated from sensitive audit events (identity overwrite/collision/merge, denied re-registration, failed login). Mirrors the `error_groups` workflow: an open notification is acknowledged, and a new occurrence of the same incident re-opens it.

| Column            | Type      | Description                        |
|-------------------|-----------|-----------------------------------|
| id                | INTEGER   | PK, auto-increment                |
| fingerprint       | TEXT      | Normalized identifier of the incident. |
| action            | TEXT      | Generating audit action.          |
| target            | TEXT      | Affected object (nullable).       |
| actor             | TEXT      | Actor (nullable).                 |
| severity          | TEXT      | Severity (nullable).              |
| details           | TEXT      | Description (nullable).           |
| status            | TEXT      | `open` (default), `acknowledged`. |
| occurrence_count  | INTEGER   | Number of occurrences (default 1).|
| first_seen        | TIMESTAMP | First time seen (nullable).       |
| last_seen         | TIMESTAMP | Most recent time seen (nullable). |
| acknowledged_by   | TEXT      | Who acknowledged (nullable).      |
| acknowledged_at   | TIMESTAMP | When acknowledged (nullable).     |
| created_at        | TIMESTAMP | Creation timestamp (default now). |
| updated_at        | TIMESTAMP | Last update timestamp (default now). |

Indexes: `idx_security_notif_status` on (`status`, `last_seen`); `idx_security_notif_fingerprint` on `fingerprint`.

---

## Infrastructure / Scheduler Tables

### `dsc_infra_info`
Single-row table holding app/infra metadata and release-check state.

| Column              | Type     | Description                        |
|---------------------|----------|------------------------------------|
| id                  | INTEGER  | PK, always `1` (`CHECK (id = 1)`) |
| web_version         | TEXT     | Web/API version                    |
| db_version          | TEXT     | DB schema version                  |
| latest_release      | TEXT     | Latest release tag (nullable)      |
| latest_release_url  | TEXT     | Release URL (nullable)             |
| update_available    | BOOLEAN  | Whether an update is available     |
| release_check_ok    | BOOLEAN  | Whether the last check succeeded   |
| release_checked_at  | TIMESTAMP | Last release check time (nullable) |
| updated_at          | TIMESTAMP | Last update timestamp              |

### `scheduler_tasks`
One row per scheduled background task.

| Column       | Type      | Description                        |
|--------------|-----------|------------------------------------|
| task_name    | TEXT      | PK, task key                       |
| display_name | TEXT      | Human-readable name                |
| next_run_at  | TIMESTAMP | Next scheduled run (nullable)      |
| last_run_at  | TIMESTAMP | Last run time (nullable)           |
| last_status  | TEXT      | `idle`/`running`/`success`/`failure` |
| last_message | TEXT      | Last run message (nullable)        |
| updated_at   | TIMESTAMP | Last update timestamp              |

### `scheduler_task_runs`
Execution history of scheduler tasks.

| Column         | Type      | Description                 |
|----------------|-----------|-----------------------------|
| id             | INTEGER   | PK, auto-increment         |
| task_name      | TEXT      | Task key                    |
| started_at     | TIMESTAMP | Run start time              |
| finished_at    | TIMESTAMP | Run end time (nullable)     |
| status         | TEXT      | Run status                  |
| message        | TEXT      | Run message (nullable)      |
| trigger_source | TEXT      | Manual/schedule trigger     |
| created_at     | TIMESTAMP | Creation timestamp          |

Index: `idx_scheduler_runs_task_started` on (`task_name`, `started_at DESC`).

### `pending_reregistrations`
**v2.0.0-rc3.** Identity presented by a node whose re-registration awaits approval; one row per node.

| Column | Type | Description |
|---|---|---|
| agent_id | TEXT | PK, node concerned |
| new_agent_id | TEXT | Agent id presented (differs after the loss of the LCM state) |
| node_name, lcm_version, registration_type | TEXT | As presented |
| certificate_* | TEXT | Certificate presented (thumbprint, subject, issuer, validity, public key, DER) |
| configuration_names | TEXT | Requested names (JSON), applied on approval |
| ip_address | TEXT | Source address |
| requested_at | TIMESTAMP | Date of the request (UTC) |

### `configuration_repo_settings`
Single-row table holding the configuration-repository sync settings.

| Column                      | Type     | Description                       |
|-----------------------------|----------|-----------------------------------|
| id                          | INTEGER  | PK, always `1`                   |
| enabled                     | BOOLEAN  | Repository sync enabled          |
| repository_url              | TEXT     | Git repository URL               |
| branch                      | TEXT     | Branch to sync (default `main`)  |
| checkout_directory          | TEXT     | Local checkout directory         |
| compiler_script             | TEXT     | Compiler script path             |
| powershell_executable       | TEXT     | PowerShell executable (`pwsh`)   |
| repository_username         | TEXT     | Git username (optional)          |
| repository_password         | TEXT     | Git password/token (optional)    |
| sync_interval_mins          | INTEGER  | Sync interval in minutes         |
| compile_on_node_registration | BOOLEAN | Compile when a node registers   |
| legacy_imported             | BOOLEAN  | Whether legacy config was imported |
| updated_at                  | TIMESTAMP | Last update timestamp          |
| last_imported_commit        | TEXT     | **v2.0.0-rc3.** Last commit fully compiled and imported. `NULL`: not recorded yet; empty: an import is owed |

### `dsc_settings`
Single-row table (id = 1) holding the DSC server's hot-adjustable settings, modified through the admin API (`GET`/`PUT /api/v1/dsc/settings`) without a restart.

| Column            | Type      | Description                        |
|-------------------|-----------|-----------------------------------|
| id                | INTEGER   | PK, always `1` (`CHECK (id = 1)`). |
| certificate_rotation_enabled | BOOLEAN | Emit the `DSC-certificateRotation` header (default 0). |
| certificate_renewal_days | INTEGER | Renewal window in days (default 30). |
| legacy_imported   | BOOLEAN   | Whether legacy config was imported (default 0). |
| reregistration_mode | TEXT    | Re-registration policy for persistent nodes (`deny`/`approval`/`proof`/`window`/`allow`; default `deny`). |
| ephemeral_reregistration_mode | TEXT | Same modes for non-persistent nodes (default `approval`). |
| default_persistent | BOOLEAN  | Make a newly registered node persistent (default 1). |
| persistent_name_regex | TEXT | RE2 regex marking a node persistent by name (nullable). |
| non_persistent_name_regex | TEXT | RE2 regex marking a node non-persistent by name (nullable). |
| drift_enabled      | BOOLEAN   | Configuration drift detection (nullable). |
| drift_detection_interval_mins | INTEGER | Drift scan interval (nullable). |
| drift_transition_threshold | INTEGER | Transitions before a drift event (nullable). |
| drift_period_hours | INTEGER   | Drift observation window (nullable). |
| drift_alert_repeat_minutes | INTEGER | Drift alert repeat delay (nullable). |
| drift_max_resources_per_report | INTEGER | Per-report resource cap (nullable). |
| updated_at         | TIMESTAMP | Last update timestamp. |
| rollout_membership_refresh_batch | INTEGER | No effect since 2.0.2: the monitor refreshes every node at each pass (v2.0.0; default 1000). |
| group_deployment_paused | BOOLEAN | Global rollout pause (v2.0.0; default 0). |
| registration_validation_mode | TEXT | `strict` (fresh install) / `lax` (upgrade) at registration (v2.0.0; default `strict`). |
| quarantine_enabled  | BOOLEAN   | Master switch for the built-in Quarantine ring (v2.0.0; `1` fresh install, `0` upgrade). |
| group_deployment_enabled | BOOLEAN | Master switch for rings and gates (v2.0.0; default 0). |
| rollout_console_only | BOOLEAN | Release the rings from the console only (v2.0.1; default 0). |
| reenroll_trashed_nodes | BOOLEAN | A node in the trash that is pre-enrolled again can register again (v2.0.2; default 0). |
| config_revision     | INTEGER   | Global configuration revision counter (v2.0.0; default 0). |
| saml_allow_mutable_nameid | BOOLEAN | Accept `emailAddress`/`unspecified`/empty SAML NameID formats (v2.0.0; `1` on upgrade with a mutable binding, `0` fresh). |

---

## Rollout (Deployment Rings) Tables

The progressive-rollout tables (all created by the `0002_v2_0_0` migration). See [Rollout](dscpull/rollout.md) for the operator guide.

### `deployment_groups`
A deployment ring (canary, pilot, wide, prod …). A node belongs to exactly one ring; membership is decided by a rule match, a forced assignment, or quarantine/orphan.

| Column       | Type      | Description                       |
|--------------|-----------|-----------------------------------|
| id           | INTEGER   | PK, auto-increment                |
| name         | TEXT      | Unique ring name.                 |
| description  | TEXT      | Human-readable description (nullable). |
| position     | INTEGER   | Ordering / matching priority (default 0; lower = higher priority). |
| gate_enabled | BOOLEAN   | Whether the ring's rollout gate is enforced (default 1). |
| created_at   | TIMESTAMP | Creation timestamp (default now). |
| updated_at   | TIMESTAMP | Last update timestamp (default now). |

### `group_dependencies`
The dependency DAG between rings: a ring opens only when each ring it depends on has validated **and** opened.

| Column               | Type      | Description                    |
|----------------------|-----------|--------------------------------|
| id                   | INTEGER   | PK, auto-increment            |
| group_id             | INTEGER   | FK → `deployment_groups.id`.  |
| depends_on_group_id  | INTEGER   | FK → `deployment_groups.id` (upstream ring). |
| created_at           | TIMESTAMP | Creation timestamp (default now). |

Unique (`group_id`, `depends_on_group_id`). Index: `idx_group_dependencies_group` on `group_id`. The graph must be acyclic.

### `group_rollout_policy`
The per-ring promotion policy (mode, threshold, safety).

| Column                   | Type      | Description                    |
|--------------------------|-----------|--------------------------------|
| group_id                 | INTEGER   | PK, FK → `deployment_groups.id`. |
| gate_enabled             | BOOLEAN   | When `false` the ring runs open (default 1). |
| promotion_mode           | TEXT      | `automatic` (default) or `manual`. |
| promotion_percent        | REAL      | Minimum share of validated upstream nodes (default 100). |
| failure_tolerance_percent | REAL     | Auto-freeze threshold on the ring's own failures (default 10). |
| observation_minutes      | INTEGER   | Soak time before release (default 0). |
| empty_dependency         | TEXT      | `block` (default) or `open` for an empty upstream ring. |
| updated_at               | TIMESTAMP | Last update timestamp (default now). |

### `group_gate`
The materialized gate state per ring, computed by the rollout monitor and read by a node's pull.

| Column               | Type      | Description                    |
|----------------------|-----------|--------------------------------|
| group_id             | INTEGER   | PK, FK → `deployment_groups.id`. |
| state                | TEXT      | `open`/`closed`/`manual_wait`/`frozen`/`forced_open`/`paused`/`error` (default `open`). |
| version              | TEXT      | Configuration version the gate applies to (nullable). |
| config_revision      | INTEGER   | Configuration revision of the released decision (default 0). |
| percent              | REAL      | Current validated percentage (default 100). |
| applied_members      | INTEGER   | Nodes that applied (default 0). |
| validated_members    | INTEGER   | Nodes validated (default 0). |
| total_members        | INTEGER   | Total ring members (default 0). |
| blocking_group_id    | INTEGER   | Upstream ring blocking this one (nullable). |
| blocking_reason      | TEXT      | Human-readable block reason (nullable). |
| missing_nodes        | TEXT      | Nodes that stopped reporting (nullable). |
| deploying_version    | TEXT      | Version being deployed (v2.0.0; nullable). |
| satisfied_since      | TIMESTAMP | When the current soak began (v2.0.0; nullable). |
| satisfied_version    | TEXT      | Version the soak is scoped to (v2.0.0; nullable). |
| forced_version       | TEXT      | Version a force applies to (nullable). |
| forced_by            | TEXT      | Who forced open (nullable). |
| forced_reason        | TEXT      | Forced-open justification (nullable). |
| forced_at            | TIMESTAMP | When forced (nullable). |
| frozen_manually      | BOOLEAN   | Whether the freeze was manual (default 0). |
| approved_version     | TEXT      | Version a manual-promotion approval applies to (item 6; nullable). |
| approved_by          | TEXT      | Who approved the promotion (item 6; nullable). |
| approved_at          | TIMESTAMP | When approved (item 6; nullable). |
| approved_reason      | TEXT      | Approval justification (item 6; nullable). |
| approved_members     | TEXT      | Nodes the approval covers, each with a hash of its configuration name and checksum (JSON; nullable). |
| updated_at           | TIMESTAMP | Last update timestamp (default now). |

### `group_gate_events`
Append-only gate event history (who forced/froze when and why).

| Column     | Type      | Description                    |
|------------|-----------|--------------------------------|
| id         | INTEGER   | PK, auto-increment            |
| group_id   | INTEGER   | FK → `deployment_groups.id`.  |
| action     | TEXT      | `force`/`freeze`/`unfreeze`/`auto_frozen`/`blocked`, … |
| reason     | TEXT      | Explanation (nullable).        |
| actor      | TEXT      | Actor (nullable).             |
| version    | TEXT      | Version involved (nullable).  |
| percent    | REAL      | Percentage at the time (nullable). |
| created_at | TIMESTAMP | Event timestamp (default now). |

Index: `idx_group_gate_events_group` on (`group_id`, `created_at`).

### `group_rules`
A membership rule assigning nodes to a ring based on a tag (key/value), or a tag plus a node-name regex. The first enabled matching rule (by order) wins. A **name-only** rule is never accepted (the node declares its own name).

| Column       | Type      | Description                    |
|--------------|-----------|--------------------------------|
| id           | INTEGER   | PK, auto-increment            |
| group_id     | INTEGER   | FK → `deployment_groups.id`.  |
| match_on     | TEXT      | `tag` or `both` (a name-only `name` rule is refused on save, and a legacy `name` rule is inert until a tag key is added); the DDL default is `'name'`. |
| name_pattern | TEXT      | Node-name regex (nullable).   |
| tag_key      | TEXT      | Tag key to match (nullable).  |
| tag_value    | TEXT      | Tag value to match (nullable). |
| priority     | INTEGER   | Rule priority (default 0).    |
| enabled      | BOOLEAN   | Whether the rule is active (default 1). |
| created_at   | TIMESTAMP | Creation timestamp (default now). |
| updated_at   | TIMESTAMP | Last update timestamp (default now). |

Index: `idx_group_rules_group` on `group_id`.

### `agent_group_assignments`
A forced assignment pinning a node to a ring, bypassing the auto-calculation. Always wins over rules.

| Column    | Type      | Description                       |
|-----------|-----------|-----------------------------------|
| agent_id  | TEXT      | PK, FK → `agents.agent_id`.       |
| group_id  | INTEGER   | FK → `deployment_groups.id`.      |
| reason    | TEXT      | Justification (required, audited).|
| forced_by | TEXT      | Who forced it (nullable).         |
| forced_at | TIMESTAMP | When forced (default now).        |

### `ring_deployment_members`
The pinned set of ring members recorded when a ring starts deploying a new version — the stable denominator for the promotion ratio (the version-scoped deployment window).

| Column   | Type    | Description                    |
|----------|---------|--------------------------------|
| group_id | INTEGER | FK → `deployment_groups.id`.   |
| version  | TEXT    | Configuration version.         |
| agent_id | TEXT    | FK → `agents.agent_id`.        |

PK = (`group_id`, `version`, `agent_id`). Index: `idx_ring_deployment_members_group` on (`group_id`, `version`).

---

## Relationships

- `user_api_tokens.user_id` → `users.id`
- `user_sessions.user_id` → `users.id`
- `agents.certificate_*` — node certificate identity used by the client-cert middleware (enrollment thumbprint).
- `agent_tags.agent_id` → `agents.agent_id`
- `agent_configurations.agent_id` → `agents.agent_id`
- `agent_ips.agent_id` → `agents.agent_id`
- `configuration_model.previous_id` → `configuration_model.id` (version chain)
- `node_properties.property_id` → `properties.id`
- `reports.agent_id` → `agents.agent_id` (logical; no strict FK)
- `error_occurrences.fingerprint` → `error_groups.fingerprint`
- `error_occurrences.node_id` → `agents.agent_id` (logical; the error-detection grace period joins on this)
- `drift_state.agent_id` / `drift_events.agent_id` → `agents.agent_id` (logical; joined for the drift detection/retention tasks)
- `security_notifications` — standalone (no FK); a notification is deduplicated by `fingerprint`.
- `audit` — standalone (no FK; append-only).
- `dsc_settings` — standalone single-row table (id = 1).
- `group_dependencies.group_id` / `group_dependencies.depends_on_group_id` → `deployment_groups.id`
- `group_rollout_policy.group_id` → `deployment_groups.id`
- `group_gate.group_id` → `deployment_groups.id`
- `group_gate_events.group_id` → `deployment_groups.id`
- `group_rules.group_id` → `deployment_groups.id`
- `agent_group_assignments.group_id` → `deployment_groups.id`; `agent_group_assignments.agent_id` → `agents.agent_id`
- `ring_deployment_members.group_id` → `deployment_groups.id`; `ring_deployment_members.agent_id` → `agents.agent_id`

---

## Schema Evolution

The migration runner is the single source of truth (F26/FN3): the old `schema_*.sql` files, the manual `migration_v*.sql` scripts and the start-up `*_schema_ensure.go` functions are folded into the ordered migration list, so the three sources can no longer disagree. To change the schema:

- **New columns/tables** are added to a migration (currently `0001_initial` for the base schema, `0002_v2_0_0` for the 2.0.0 changes). Each migration carries a SQLite and an MSSQL variant.
- **SQLite** uses `CREATE TABLE IF NOT EXISTS` / `ALTER TABLE ... ADD COLUMN`, both idempotent.
- **MSSQL** uses `IF NOT EXISTS` guards for idempotent creation and `ALTER TABLE ... ADD` migrations for new columns.

> Always back up your database before applying schema changes or upgrading.
