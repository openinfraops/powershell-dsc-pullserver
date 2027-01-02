# Audit trail

The server records security-relevant actions in an `audit` table and (when the
[syslog output](syslog.md) is enabled) forwards each event to a remote syslog
server as a structured stream. This page documents exactly what is recorded,
where it is stored, how to query it, how long it is retained, and who can read
it. It also records the outcome of a review performed against the feature, with
the identified gaps and their follow-up issues.

---

## Storage

Audit events are stored in the `audit` table (created by the `0001_initial` migration, which the migration runner applies on both fresh installs and upgrades — the audit table and its append-only triggers are part of the base schema). Every event is written by `db.InsertAudit(...)` /
`db.InsertAuditBeforeAfter(...)`, which also forwards the entry to syslog when
the syslog output is enabled (`MSGID = AUDIT`, structured data `audit@48577`).

| Column       | Type          | Description                                       |
|--------------|---------------|---------------------------------------------------|
| `id`         | integer (PK)  | Auto-incremented row id.                          |
| `user_email` | varchar(255)  | Actor email (nullable; empty for system/node actions). |
| `action`     | varchar(128)  | Action type: `create`, `update`, `delete`, `login`, `trash`, `restore`, `revert`, `run`, `preenroll`, `error_group.<status>`, … |
| `target`     | varchar(255)  | Object type the action applies to (`user`, `module`, `configuration_model`, `agent`, `scheduler_config`, `saml_config`, `authentication_settings`, `error_groups`, `scheduler_task`). |
| `details`    | text          | Human-readable description of the event.          |
| `before_value` | text        | Previous value of the changed field (nullable).   |
| `after_value`  | text        | New value of the changed field (nullable).        |
| `ip_address` | varchar(45)   | Address of the client, without its port. Empty for an action of the server itself. Behind a reverse proxy, it is the address of the proxy unless `web_ui.trusted_proxies` contains it. |
| `created_at` | datetime      | Event timestamp.                                  |

> **Before/after value (gap #7).** The trail stores the old and new value of the
> changed field in the `before_value` / `after_value` columns, in addition to
> the free-text `details` message. They are populated for the state-change
> events that have a clear old/new value: tag changes (`tag.set` / `tag.delete`),
> a configuration revert (the replaced active version → the promoted version),
> an admin-forced certificate rotation (`force_cert_rotation` 0→1 / 1→0) and an
> identity overwrite (old → new certificate thumbprint). Other events describe
> the resulting state in `details` only.
>
> **Identity overwrites.** At node registration, if an existing `agent_id`
> re-registers with a **different certificate thumbprint** — a renewal, a bad
> clone or a takeover — an `agent.overwrite` entry records the old and new
> thumbprint, the node name, the registration type (policy used) and the source
> IP. If a `node_name` is claimed by a **second live identity** (different
> `agent_id`, different thumbprint, still active within a 5-minute window) an
> `agent.collision` entry is recorded instead of silently accepting the
> overwrite. Both entries use the node itself as the actor (`node:<agent_id>`).
>
> **Re-registration policy.** Every re-registration attempt of an
> existing node, persistent or not, is recorded as an
> `agent.reregistration` entry (actor `node:<agent_id>`) with the old and new
> certificate thumbprint, the source IP, the mode and the outcome
> (`allowed` / `denied` / `pending` / `proof_ok` / `proof_failed` /
> `window_open` / `window_closed`). The admin actions that configure the policy
> are audited with the admin as actor (`agent.persistent`,
> `agent.approve_reregistration`, `agent.reregistration_window`).

---

## Audited events

| Event                                              | `action`                               | `target`             |
|----------------------------------------------------|----------------------------------------|----------------------|
| Configuration (MOF) upload                         | `create`                               | `configuration_model`|
| Configuration (MOF) deletion                       | `delete`                               | `configuration_model`|
| Configuration revert to a version                  | `revert`                               | `configuration_model`|
| Module upload (`.nupkg` or `.zip`)                 | `create`                               | `module`             |
| Module deletion                                    | `delete`                               | `module`             |
| User create / update / delete                      | `create` / `update` / `delete`         | `user`               |
| User password change                               | `update`                               | `user`               |
| Own password not changed, the current one is wrong (2.0.3) | `password.refused`             | `user`               |
| Rule for the passwords changed (admin, one entry for each, 2.0.3) | `settings.update`       | `authentication_settings` |
| API token created, revoked or deleted (2.0.3)       | `create` / `revoke` / `delete`         | `api_token`          |
| Agent pre-enrollment (admin, with tags)             | `preenroll`                            | `agent`              |
| Agent tag set (single or bulk)                      | `tag.set`                              | `agent`              |
| Agent tag delete (single value or all)              | `tag.delete`                           | `agent`              |
| Agent identity overwrite at registration            | `agent.overwrite`                      | `agent`              |
| Agent node-name collision at registration           | `agent.collision`                      | `agent`              |
| Agent re-registration attempt                       | `agent.reregistration`                 | `agent`              |
| Agent set persistent flag (admin)                   | `agent.persistent`                     | `agent`              |
| Agent apply persistent name rule (admin)            | `agent.persistent_rule_apply`          | `agent`              |
| Agent apply non-persistent name rule (admin)        | `agent.non_persistent_rule_apply`      | `agent`              |
| Agent approve re-registration (admin)               | `agent.approve_reregistration`         | `agent`              |
| Agent reject re-registration (admin)                | `agent.reject_reregistration`          | `agent`              |
| Agent replaced under the same name                  | `agent.identity_merge`                 | `agent`              |
| Agent open re-registration window (admin)           | `agent.reregistration_window`          | `agent`              |
| Agent trash / restore                              | `trash` / `restore`                    | `agent`              |
| Bulk agent trash / restore                         | `trash` / `restore`                    | `agent`              |
| SAML configuration update                          | `update`                               | `saml_config`        |
| Error-group status update                          | `error_group.<status>`                 | `error_groups`       |
| Scheduler configuration update                     | `update`                               | `scheduler_config`   |
| Manual scheduler task run                          | `run`                                  | `scheduler_task`     |
| Successful user login                              | `login`                                | `users`              |
| Failed user login                                  | `login.failed`                         | `users`              |
| Node enrollment / re-registration (certificate renewal) | `agent.register`                 | `agent`              |
| Configuration (MOF) download by node               | `configuration.download`               | `configuration_model`|
| Version that a node runs, encrypted for its new certificate, downloaded while its ring is closed (2.0.2) | `configuration.download_held` | `configuration_model`|
| Module download by node                            | `module.download`                      | `module`             |
| Forced certificate rotation (admin)                | `agent.cert_rotation`                  | `agent`              |
| Node-initiated certificate rotation (node)          | `agent.certificate_rotation`           | `agent`              |
| Registration field validation (lax mode only, v1.17) | `agent.register_validation`          | `agent`              |
| Rollout gate forced (admin, v1.17)                  | `rollout.gate.force`                   | `group`              |
| Rollout gate frozen manually (admin, v1.17)         | `rollout.gate.manual_freeze`           | `group`              |
| Rollout gate auto-frozen (system, v1.17)            | `rollout.gate.auto_frozen`             | `group`              |
| Rollout ring blocked (system, v1.17)                | `rollout.gate.blocked`                 | `group`              |
| Rollout gate promotion approved (admin, 2.0.0-rc3)  | `rollout.gate.approve`                 | `group`              |
| Rollout gate promotion unapproved (admin, 2.0.0-rc3)| `rollout.gate.unapprove`               | `group`              |
| Rollout gate unfrozen (admin)                       | `rollout.gate.unfreeze`                | `group`              |
| Rollout policy or dependency changed (admin)        | `rollout.policy.update` / `rollout.dependency.add` / `rollout.dependency.remove` | `group` |
| Global rollout pause (admin)                        | `rollout.pause` / `rollout.resume`     | `deployment`         |
| Request refused, reserved to the console (2.0.1)    | `rollout.console_only.refused`         | `deployment`         |
| Ring created, updated, deleted or synchronised (admin) | `group.create` / `group.update` / `group.delete` / `group.sync` | `group` |
| Membership rule created, updated or deleted (admin) | `group.rule.create` / `group.rule.update` / `group.rule.delete` | `group` |
| Node forced into a ring, or released (admin)        | `group.force.set` / `group.force.clear` | `agent`             |
| Node moved to another ring by a tag or a rule       | `group.move`                           | `agent`              |
| Node enters or leaves maintenance (admin)           | `agent.maintenance.enter` / `agent.maintenance.exit` | `agent` |
| Configuration linked to a node, or unlinked (admin) | `agent.configuration.assign` / `agent.configuration.unassign` | `agent` |
| Overlap between rings confirmed when tagging (admin) | `tag.overlap.confirm`                 | `agent`              |
| Node purged by hand (admin)                         | `purge`                                | `agent`              |
| Node not compiled because its name is not safe      | `compile.node_name_refused`            | `agent`              |
| DSC settings changed (admin)                        | `settings.update`                      | `dsc_settings`       |
| Quarantine turned on or off (admin)                 | `quarantine.enable` / `quarantine.disable` | `dsc_settings`   |
| Console session renewal refused                     | `session.refresh`                      | `session`            |
| SAML account migration                              | `saml.migration.captured` / `.promoted` / `.switched` / `.switch_failed` | `user` |
| First SAML sign-in with a mutable NameID            | `saml.login.mutable_nameid`            | `user`               |

---

## How to query it

- **Web UI** — `GET /web/admin/audit` (`internal/assets/templates/audit.tmpl`), admin only.
- **API** (all admin only):
  - `GET /api/v1/audit` — paginated JSON, DataTables-compatible, with filters
    (`users`, `actions`, `date_from`, `date_to`, `search`) and ordering.
  - `GET /api/v1/audit/filters` — distinct users and actions for dropdowns.
  - `GET /api/v1/audit/export` — full CSV export (`audit_export.csv`). A cell that starts like a formula gets a `'` before it (2.0.3).
  - `GET /api/v1/audit/export/json` — full bulk JSON export (`audit_export.json`),
    with an optional `after_id` cursor for incremental reads (rows with `id`
    greater than the cursor, ascending).
- **Direct SQL**:
  ```sql
  SELECT id, user_email, action, target, details, before_value, after_value, ip_address, created_at
  FROM audit
  ORDER BY created_at DESC
  LIMIT 100;
  ```

The audit page provides filters for users, actions, and date range, along with a CSV export and paginated event list:

![Audit page with event filters, export, and audit history](img/dsc_console_audit_trail.png)

---

## Retention

The purge/cleanup workers **never remove audit entries**. A code review of every
cleanup path confirms there is no `DELETE FROM audit` (or truncate/drop of the
audit table) anywhere in the application:

- `report_cleanup` → deletes from `reports` and `error_occurrences`.
- `agent_purge` → deletes from `agents` and linked child rows.
- `configuration_version_cleanup` → prunes `configuration_model` versions.
- `log_rotation` → deletes rotated log files on disk.
- `error_occurrence` purge → deletes from `error_occurrences` only.

There is **no audit-specific retention setting**: audit rows are retained
indefinitely. Operators who need bounded retention or archival must implement
it externally (there is no built-in prune/archive mechanism for the audit
table).

> **Immutability (gap #8).** The `audit` table is protected by append-only
> triggers: SQLite `BEFORE UPDATE` / `BEFORE DELETE` triggers raise `ABORT`,
> and MSSQL `INSTEAD OF UPDATE` / `DELETE` triggers raise an error. The
> application never updates or deletes audit rows, and a direct `UPDATE` or
> `DELETE` from a database client is now rejected. (A database administrator
> with full control of the server could still disable the triggers; the
> protection raises the bar but is not an absolute guarantee against a
> super-user.)

---

## Access control

Only the **admin** role can read the audit trail. Every audit route is wrapped
in the `adminOnly` middleware, which checks `auth.IsAdmin` (`role == "admin"`):

- `GET /api/v1/audit`, `GET /api/v1/audit/filters`, `GET /api/v1/audit/export`,
  `GET /api/v1/audit/export/json` → `jwtAuthMiddleware(adminOnly(...))`.
- `/web/admin/audit` → `WebJWTAuthMiddleware` + `WebAdminOnly`.

Regular `user`-role accounts cannot read audit entries via the API or the web
UI.

---

## Sensitive data

Audit entries and the log file do **not** contain secrets:

- A password change logs the target email and id — **never** the password.
- The entries on an API token have its label, its owner and its end — **never** the token.
- No audit entry or log line includes the registration key, the JWT
  `shared_secret`, or the contents of a MOF/module.
- The local log file and the syslog output sanitize control characters (to
  prevent log-line injection) and never emit the secret values.

---

## Review — gaps & follow-up issues

The audit trail was reviewed before 1.11.0, in the previous repository of the
project. The gaps below were identified. All of the gaps **1 to 9** have since
been **resolved** on the `v1.11.0` branch.

### 1. Failed logins are not audited — **resolved**
Failed login attempts (unknown user, wrong password, password auth on a
SAML-source account) now write a `login.failed` audit entry with the attempted
username, the reason, and the source IP. Resolved on the `v1.11.0` branch.

### 2. DSC node registration is not audited — **resolved**
`RegisterHandler` now writes an `agent.register` entry for every successful
enrollment or re-registration (certificate renewal), with the node as actor,
the node name, registration type, thumbprint and source IP. Resolved on the
`v1.11.0` branch.

### 3. MOF/module download by nodes is not audited — **resolved**
`ConfigurationContent` writes a `configuration.download` entry and
`ModuleDownloadHandler` a `module.download` entry (the node is resolved from the
presented client certificate when possible, else the client IP). Resolved on
the `v1.11.0` branch.

### 4. Forced certificate rotation is not audited — **resolved**
`AgentRotateCertificateHandler` now writes an `agent.cert_rotation` entry
(admin actor) with the before/after value of `agents.force_cert_rotation`.
Resolved on the `v1.11.0` branch.

The **node-initiated** rotation (`CertificateRotationHandler`, MS-DSCPM
`CertificateRotation`) is audited separately with an `agent.certificate_rotation`
entry (actor `node:<agent_id>`), recording the before/after certificate
thumbprint and the source IP — and is **refused** when client-certificate
validation is disabled (see [DSC Security](dscpull/security.md)).

### 5. ZIP module upload audit used a stale schema (bug) — **resolved**
The `.zip` path in `module_upload.go` now goes through `db.InsertAudit`, so the
entry matches the real `audit` table. Resolved on the `v1.11.0` branch.

### 6. Audit table was not created on SQLite (bug) — **resolved**
`internal/store/migrations/0001_initial.sqlite.sql` creates the `audit` table
(`CREATE TABLE IF NOT EXISTS audit`), so the trail works on SQLite deployments.
Resolved on the `v1.11.0` branch.

### 7. No structured before/after value — **resolved**
The `audit` table now has `before_value` / `after_value` columns and
`db.InsertAuditBeforeAfter(...)` records them. They are populated for tag
changes, configuration reverts and forced certificate rotations. Resolved on
the `v1.11.0` branch.

### 8. No integrity / tamper protection — **resolved**
The `audit` table's append-only triggers are created by the `0001_initial`
migration — SQLite `BEFORE UPDATE`/`DELETE` that `RAISE(ABORT)`, and MSSQL
`INSTEAD OF UPDATE`/`DELETE` that raise an error — so any `UPDATE` or `DELETE`
of an audit row is rejected. Resolved on the `v1.11.0` branch.

### 9. No bulk structured export — **resolved**
`GET /api/v1/audit/export/json` (admin only) streams the full audit trail as a
JSON array, with an optional `after_id` cursor for incremental consumption, and
it includes the structured before/after values. Resolved on the `v1.11.0`
branch.
