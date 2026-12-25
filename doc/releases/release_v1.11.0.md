# Release v1.11.0

Date: 2026-12-02

This release hardens the DSC Pull Server: it fixes the false `403` that a node
whose LCM has **both** a `ConfigurationRepositoryWeb` and a `ReportServerWeb`
hit on its second registration in `deny` mode, fixes a `500` on the
security-notifications endpoint, expands the audit trail (issues #95 gaps
#1–#9), adds a reviewable security-notification tray, adds a non-persistent node
name rule, hardens the scheduler, and translates all French user-facing strings
and documentation to English.

## API changes

**All changes are additive** — no existing endpoint or field changed meaning.

- *Additive:* `GET /api/v1/notifications` (admin) — list security notifications
  (also fixes the previous `500` when a stored notification had a `NULL`
  column value).
- *Additive:* `GET /api/v1/notifications/summary` — lightweight counts for the
  notification tray ("Open errors" / "Security review").
- *Additive:* `PUT /api/v1/notifications/{id}` (admin) — acknowledge a security
  notification.
- *Additive:* `POST /api/v1/dsc/settings/non-persistent-rule/apply` (admin) —
  apply the non-persistent node name rule to the fleet.
- *Additive:* `GET /api/v1/audit/export/json` (admin) — bulk JSON export of the
  audit trail.
- *Additive:* `PUT /api/v1/dsc/settings` — new field `non_persistent_name_regex`.

## Changes

### Re-registration policy: same-certificate re-registration accepted in `deny`

`deny` mode previously rejected **every** re-registration of a persistent node,
including one that presented the **same** certificate thumbprint. A node whose
LCM has both a `ConfigurationRepositoryWeb` and a `ReportServerWeb` pointing at
the same pull server registers **twice** (same `agent_id`, same certificate); in
`deny` mode the second (report-server) registration was rejected with `403`
even though it is the **same identity**, not a takeover.

A protocol trace ([MS-DSCPM](../dscpull/protocol-registration.md)) confirmed that
`RegistrationMessageType` is a free-form string and the source IP is identical
for a double registration — **neither** distinguishes the configuration-repo
registration from the report-server registration. The certificate thumbprint is
therefore the only reliable identity signal, so `deny` now:

- **accepts** a re-registration that keeps the **same** thumbprint (audited with
  `outcome=deny_same_cert`) — this also covers an LCM restart with an unchanged
  certificate; and
- **rejects** a re-registration that presents a **different** thumbprint (the
  takeover case, HTTP `403`).

The `reregistration_mode=window` mode is now a first-class setting exposed on
the DSC settings page, and the "Open re-registration window" action is only
enabled when that mode is active (the server also rejects it with `400`
otherwise).

### Security notifications: `500` fixed + reviewable tray

`ListSecurityNotifications` scanned nullable columns (`target`, `actor`,
`severity`, `details`) directly into Go `string` values, so a `NULL` value
caused a scan error and a `500` on `/api/v1/notifications` and the summary. The
columns are now scanned via `sql.NullString`. Security notifications are also
now surfaced in the Web UI notification tray with a "Security review" link and
an acknowledge action.

### Audit trail expansion (issue #95)

The audit trail now records before/after values for the affected fields, is
protected against modification (append-only), covers more events, and can be
exported in bulk as JSON:

- `before`/`after` values for tag changes, configuration-model revert, and
  identity overwrite (node thumbprint), plus an append-only
  (`audit_append_only`) guard on the audit table.
- Failed login attempts (rate-limited login path).
- Node registration, MOF/module downloads, and forced certificate rotation.
- ZIP module uploads (correctly audited; `audit` table also created on SQLite).
- `GET /api/v1/audit/export/json` bulk export (gap #9).

The `doc/Audit.md` gaps #1–#9 are marked resolved.

### Non-persistent node name rule + pre-enrollment protection

The DSC settings page gained a non-persistent node name rule (the mirror of the
existing persistent rule), applied fleet-wide via
`POST /api/v1/dsc/settings/non-persistent-rule/apply`. Nodes created
(pre-enrolled) ahead of their first contact are protected so their identity is
not silently overwritten.

### Scheduler hardening

Manual repository runs now pass the certificate/secret, per-node compilation is
more resilient (a failure on one node no longer aborts the whole run), and the
task table auto-refreshes.

### Registration success logging

A successful enrollment / re-registration now writes an explicit success log
line for correlation with the re-registration policy verdicts.

### Internationalisation

All French comments, log messages, UI titles, PowerShell output and
documentation have been translated to English.

## Impacted files

- `handlers/reregistration_policy.go`
- `handlers/reregistration_policy_test.go`
- `handlers/register.go`
- `handlers/agent_persistent_api.go`
- `handlers/security_notifications_api.go`
- `handlers/audit_list.go`
- `handlers/agent_identity_audit.go`
- `handlers/agent_tags_audit.go`
- `handlers/dsc_settings_api.go`
- `internal/db/security_notifications.go`
- `internal/db/security_notifications_test.go`
- `internal/db/audit_schema_ensure.go`
- `internal/db/dsc_settings.go`
- `internal/routes/web_routes.go`
- `web/node.js`
- `web/notifications.js`
- `web/notifications_page.js`
- `web/dsc_settings.js`
- `templates/notifications.tmpl`
- `templates/dsc_settings.tmpl`
- `db/migration_v1.11.0.sql`
- `db/schema_sqlite.sql`
- `db/schema_mssql.sql`
- `doc/dscpull/security.md`
- `doc/dscpull/protocol-registration.md`
- `doc/Audit.md`
- `doc/dscpull/README.md`
