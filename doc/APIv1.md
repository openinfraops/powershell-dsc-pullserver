# API v1 Endpoints Reference

This document lists the REST endpoints exposed under `/api/v1/` by the DSC Pull Server. It covers user, agent, configuration, module, property, SAML, and authentication management.

---

## Authentication

### POST `/api/v1/login`
- Authenticates a user, returns a JWT.
- Body: `{ "username": "...", "password": "..." }`
- Response: `{ "token": "..." }`

> **Brute-force protection:** this endpoint is rate-limited per client IP. After **5 failed attempts** within a **15-minute window**, further attempts from that IP return **HTTP 429** with `Retry-After: 900`. A successful login resets the counter.

#### Usage of JWT and API Tokens

After successful login, include the JWT in the `Authorization` header for all protected API requests:

```
Authorization: Bearer <your-jwt-token>
```

Alternatively, you can use an API token (created via the user tokens endpoints) in the same header:

```
Authorization: Token <your-api-token>
```

Both JWT and API tokens grant access to the API according to the user's permissions. Never share your tokens. Tokens should be sent with every request to endpoints that require authentication.

---

## Users

### GET `/api/v1/users`
- List all users (admin).

### GET `/api/v1/users/{id}`
- Get user details.

### POST `/api/v1/users`
- Create a user.

### PUT `/api/v1/users/{id}`
- Update a user.

### DELETE `/api/v1/users/{id}`
- Delete a user.

### POST `/api/v1/users/{id}/active`
- Activate/deactivate a user.

### POST `/api/v1/users/{id}/password`
- Change user password.

### GET `/api/v1/users/{id}/tokens`
- List user's API tokens.

### POST `/api/v1/users/{id}/tokens`
- Create an API token.

### POST `/api/v1/users/{id}/tokens/{tokenid}/revoke`
- Revoke an API token.

### DELETE `/api/v1/users/{id}/tokens/{tokenid}`
- Delete an API token.

---

## Roles & Profile

### GET `/api/v1/user_roles`
- List available user roles.

### GET `/api/v1/my`
- Get current account info.

---

## Agents

### GET `/api/v1/agents`
- List all agents.
- Query params supported:
	- `count=1`: return only the total count.
	- `stats` (ex: `/api/v1/agents?stats`): return agent counts by status buckets:
		- `compliant` (`state` in `success|ok`)
		- `failed` (`state=failure`)
		- `pending_enroll` (`state=waiting_for_registration`)
		- `pending_apply` (`state=pending_apply`)
	- `node_name=<name>`: filter by exact node name.
	- `has_error_last_report=true|false`: filter by last report error status.
	- `reboot_pending=true|false`: filter by whether the node currently has a reboot pending.
	- `reboot_loop=true`: filter by whether the node is flagged in a reboot loop.
	- `persistent=true|false`: filter by whether the node is marked persistent (re-registration policy, #87).
	- `tag=key:value`: filter by tag.
	- Repeat `tag` multiple times to require all tags with `AND` semantics, for example: `/api/v1/agents?tag=env:prod&tag=role:web`.
- Response objects may include `tags`, returned as a map of tag keys to arrays of values.
- Response objects include the derived reboot state of the node:
	- `reboot_pending` (boolean): whether the node has requested a reboot in its last report.
	- `reboot_pending_since` (string, optional): timestamp of the first report of the current pending streak.
	- `reboot_requested_by` (string, optional): identifier of the resource that requested the reboot, in the form `<ModuleName|SourceInfo>:<ResourceId>`.
	- `reboot_loop` (boolean): whether the node has requested a reboot on N consecutive reports (default 3) over at least M minutes (default 60), i.e. it is stuck in a reboot loop.
	- `reboot_request_count` (integer): number of consecutive reports with the reboot flag set.
- The `stats` response additionally includes `reboot_pending` (nodes currently pending a reboot) and `reboot_loop` (nodes flagged in a reboot loop) counters.

### POST `/api/v1/agents/preenroll`
- **Admin only.** Pre-enroll an agent before its first registration, giving it a temporary `TEMP-*` id and optionally applying initial tags (e.g. `environment`) that the first configuration compile needs.
- Request body: `{ "node_name": "...", "tags": [ { "key": "...", "value": "..." } ] }`.
- The tags supplied here are audited (actor, source IP, applied tags) with the `preenroll` action.
- **Nodes cannot self-tag:** the DSC registration endpoint (`RegisterHandler`, `PUT`/`POST /PSDSCPullServer.svc/{node}`) never parses or stores tags. Only admins, pre-enrollment, and token/policy rules can set tags.

### GET `/api/v1/agents/{id}`
- Get agent details.
- Response may include `tags`, returned as a map of tag keys to arrays of values.
- Response also includes `force_cert_rotation` (boolean) — set when an admin has requested an ASAP certificate renewal.
- Response includes the derived reboot state of the node (`reboot_pending`, `reboot_pending_since`, `reboot_requested_by`, `reboot_loop`, `reboot_request_count`) — see the same fields under `GET /api/v1/agents`.
- Response includes the re-registration policy fields (#87):
	- `persistent` (boolean): whether the node is pinned and subject to the re-registration policy.
	- `reregistration_window_until` (string, optional): the limit (UTC, RFC3339) of an admin-opened re-registration window (`window` mode).

### POST `/api/v1/agents/{id}/rotate-certificate`
- **Admin only.** Ask the node to rotate its client certificate on its **next** cycle (sets `agents.force_cert_rotation` to `1`). The server then emits `DSC-certificateRotation: True` on the node's next pull, even outside the renewal window and even if the global certificate-rotation setting is off.

### DELETE `/api/v1/agents/{id}/rotate-certificate`
- **Admin only.** Cancel a pending ASAP certificate-renewal request (clears `agents.force_cert_rotation`).

### PUT `/api/v1/agents/{id}/persistent`
- **Admin only.** Mark / unmark a node as **persistent** (sets `agents.persistent`), which subjects it to the re-registration policy (#87).
- Request body: `{ "persistent": true|false }`.
- Unmarking (`false`) also clears any open re-registration window on the node.
- Audited (actor, source IP) with the `agent.persistent` action.

### POST `/api/v1/agents/{id}/approve-reregistration`
- **Admin only.** Approve a persistent node's pending re-registration (#87). Lifts the `pending_reregistration` state (back to `pending_apply`), marks the node `needs_recompile`, triggers an asynchronous recompile and re-serves its configuration.
- Returns `404` when the node is not currently in `pending_reregistration`.
- Audited (actor, source IP) with the `agent.approve_reregistration` action.

### POST `/api/v1/agents/{id}/reregistration-window`
- **Admin only.** Open a temporary re-registration window for a persistent node (`window` mode, #87), used to allow a one-off re-registration without permanently switching the policy to `allow`.
- Body: `{ "hours": N }` (from now) **or** `{ "until": "RFC3339" }` (absolute limit). Exactly one is required.
- Sets `agents.reregistration_window_until`; a re-registration is accepted while `now <=` that limit.
- Returns `400` when the current `dsc_settings.reregistration_mode` is not `window`: a window is only honored in `window` mode, so opening one under any other mode would silently have no effect (the UI hides the action accordingly).
- Audited (actor, source IP) with the `agent.reregistration_window` action.

### GET `/api/v1/agents/{id}/configs`
- List configs assigned to the agent.

### POST `/api/v1/agents/{id}/configs`
- Add a config to the agent.

### DELETE `/api/v1/agents/{id}/configs`
- Remove a config from the agent.

### GET `/api/v1/agents/{id}/reports`
- List agent's reports.
- Each report summary includes `reboot_requested` (boolean): whether the corresponding run requested a reboot (accepts the DSC protocol's `"True"`/`"False"` and `"1"`/`"0"` values).
- Query params supported:
	- `operationtype=<type>`: filter by operation type.
	- `mofapplied=<0|1>`: filter by whether a MOF was applied.

### GET `/api/v1/agents/{id}/reports/latest`
- Get latest report for the agent.

### GET `/api/v1/agents/{id}/reports/{jobid}`
- Get report for a specific job.

### GET `/api/v1/agents/{id}/tags`
- List agent's tags.

### PUT `/api/v1/agents/{id}/tags`
- **Admin only.** Add a value to a tag key for an agent (multiple values are allowed for the same key).
- Request body: `{ "key": "...", "value": "..." }`.
- Audited (actor, source IP, previous vs. new value) with the `tag.set` action.

### DELETE `/api/v1/agents/{id}/tags`
- **Admin only.** Remove a specific tag value (via `?key=&value=` or a JSON body `{ "key": ..., "value": ... }`), or remove all tags when neither is provided.
- Audited (actor, source IP, removed/previous value) with the `tag.delete` action.

### PUT `/api/v1/agents/bulk/tags`
- **Admin only.** Apply a tag key/value to a list of agents (`{ "agent_ids": [...], "key": "...", "value": "..." }`).
- Audited (actor, source IP, before/after per agent) with the `tag.set` action.

### GET `/api/v1/agents/{id}/audit`
- **Admin only.** Return the modification history of a node (the audit entries that mention the node), most recent first.
- Entries are matched by the agent id, which appears in the free-text `details` of the audited actions that touch a node (`preenroll`, `tag.set`, `tag.delete`, `trash`, `restore`, `agent.overwrite`, `agent.collision`, …).
- Response: JSON array of `{ "id", "user_email", "action", "target", "details", "ip_address", "created_at" }`, capped at the last 100 entries.

---

## DSC Settings

### GET `/api/v1/dsc/settings`
- **Admin only.** Read the current DSC settings stored in the `dsc_settings` table (single row `id=1`).
- Response: `{ "certificate_rotation_enabled": boolean, "certificate_renewal_days": int, "reregistration_mode": string, "ephemeral_reregistration_mode": string, "default_persistent": boolean, "persistent_name_regex": string|null, "non_persistent_name_regex": string|null, "drift_enabled": boolean|null, "drift_detection_interval_mins": int|null, "drift_transition_threshold": int|null, "drift_period_hours": int|null, "drift_alert_repeat_minutes": int|null, "drift_max_resources_per_report": int|null, "registration_validation_mode": string, "group_deployment_enabled": boolean }`.

### PUT `/api/v1/dsc/settings`
- **Admin only.** Update the DSC settings.
- Body: `{ "certificate_rotation_enabled": boolean, "certificate_renewal_days": int, "reregistration_mode": string, "ephemeral_reregistration_mode": string, "default_persistent": boolean, "persistent_name_regex": string, "non_persistent_name_regex": string, "drift_enabled": boolean|null, "drift_detection_interval_mins": int|null, "drift_transition_threshold": int|null, "drift_period_hours": int|null, "drift_alert_repeat_minutes": int|null, "drift_max_resources_per_report": int|null, "registration_validation_mode": string, "group_deployment_enabled": boolean }`.
- `certificate_renewal_days` must be `> 0` (otherwise `400`).
- `reregistration_mode` and `ephemeral_reregistration_mode` must each be one of `deny`, `approval`, `proof`, `window`, `allow` (otherwise `400`).
- `registration_validation_mode` must be one of `lax`, `strict` (otherwise `400`).
- Stored in the database — **no service restart required**.
- `default_persistent` (`true` by default) controls whether a **newly registered** node is created persistent (subject to `reregistration_mode`). Existing nodes keep their current value unless overridden per node.
- `persistent_name_regex` (optional, default `""`/`null`) is a RE2 regex applied to `node_name` that **marks** matching nodes persistent (see below). Empty/`null` disables the rule; a non-empty value must be a valid regex (otherwise `400`). Matching is done in Go (RE2, linear-time — no ReDoS).

### POST `/api/v1/dsc/settings/persistent-rule/apply`
- **Admin only.** Apply (or preview) the persistent name rule (#2): mark **persistent** (`agents.persistent = 1`) every **non-persistent** node whose `node_name` matches the rule. The rule only **tightens** — it never un-marks a node.
- Body: `{ "dry_run": boolean, "regex": string }`. Both optional. `regex` defaults to the stored `persistent_name_regex`; `dry_run` (default `false`) only counts matches without writing.
- Response: `{ "matched": int, "applied": int, "dry_run": boolean }`.
- Returns `400` when no rule is configured (neither stored nor provided) or the provided regex is invalid.
- Audited (actor, source IP) with the `agent.persistent_rule_apply` action (only when `dry_run` is `false` and at least one node is applied).

> **Scope:** these settings control server-initiated certificate rotation, the re-registration policy, registration validation and the progressive rollout. `certificate_rotation_enabled` (default `false`) turns on the `DSC-certificateRotation: True` response header for nodes whose certificate is inside the renewal window; `certificate_renewal_days` (default `30`) is that window in days before `certificate_notafter`. `reregistration_mode` (default `deny`) gates re-registration of **persistent** nodes (#87), and `ephemeral_reregistration_mode` (default `approval`) gates re-registration of **non-persistent** (ephemeral) nodes. `default_persistent` (default `true`) makes a **newly registered** node persistent by default, and `persistent_name_regex` (optional) marks matching nodes persistent by name. `registration_validation_mode` (default `strict`) rejects a malformed `AgentId`/empty `NodeName` at registration (`lax` accepts but audits). `group_deployment_enabled` (default `false`) turns on gated deployment by group (progressive rollout). See [Re-registration policy](dscpull/security.md#re-registration-policy) and [Configuration](dscpull/configuration.md).

---

## Progressive rollout

The progressive rollout (deployment rings / gate) is enabled by the global
`group_deployment_enabled` setting (**off** by default), so existing fleets are
unaffected until an administrator turns it on. When enabled, a node's
configuration pull is evaluated against its deployment ring's gate; a closed
gate keeps the node on its current configuration. The tracking endpoints below
are readable by **any authenticated user**; every mutating endpoint is
**admin only**.

### GET `/api/v1/rollout`
- Readable by any authenticated user. Returns the master-switch state and, per
  ring, the gate state, the rollout policy and the applied/validated/total
  progress.

### GET `/api/v1/rollout/gates/{id}/events`
- Readable by any authenticated user. Returns the gate event history for a ring,
  newest first (`limit` query param, default `100`, max `500`).

### GET `/api/v1/rollout/groups/{id}/dependencies`
- Readable by any authenticated user. Returns the upstream dependency ring IDs
  of a group.

### POST `/api/v1/rollout/gates/{id}/force`
- **Admin only.** Opens a group's gate for the current version with a mandatory
  non-empty `reason` (`400` otherwise). Version-scoped: when the group moves to
  a newer version the force no longer applies and the gate re-evaluates.
- Body: `{ "reason": string }`.
- Audited (`rollout.gate.force`) and historized in `group_gate_events`.

### POST `/api/v1/rollout/gates/{id}/freeze`
- **Admin only.** Freezes a group's gate (rollback / stop) — its nodes stop
  receiving the config until unfrozen. Mandatory non-empty `reason`.
- Body: `{ "reason": string }`.
- Audited (`rollout.gate.manual_freeze`) and historized.

### POST `/api/v1/rollout/gates/{id}/unfreeze`
- **Admin only.** Clears a manual freeze, returning the gate to automatic
  evaluation. Mandatory non-empty `reason`.
- Body: `{ "reason": string }`.

### PUT `/api/v1/rollout/groups/{id}/policy`
- **Admin only.** Updates a ring's gate policy.
- Body: `{ "promotion_mode": "automatic"|"manual", "promotion_percent": number, "failure_tolerance_percent": number, "gate_enabled": boolean }`.

### POST `/api/v1/rollout/groups/{id}/dependencies`
- **Admin only.** Adds an upstream dependency edge.
- Body: `{ "depends_on_group_id": int }`.
- A self-dependency or an edge that would create a cycle is rejected with `400`.

### DELETE `/api/v1/rollout/groups/{id}/dependencies/{depId}`
- **Admin only.** Removes an upstream dependency edge.

---

## Audit

> For the full description of the audit feature — audited events, stored fields,
> retention, access control and the review of gaps — see the
> [Audit trail](Audit.md) page.

### GET `/api/v1/audit`
- List audit rows (paginated, DataTables compatible).
- Query params supported (combinable):
	- `users=user1,user2` (emails)
	- `actions=login,delete`
	- `date_from=YYYY-MM-DDTHH:mm` (or `YYYY-MM-DD HH:mm:ss`)
	- `date_to=YYYY-MM-DDTHH:mm` (or `YYYY-MM-DD HH:mm:ss`)
	- DataTables params: `draw`, `start`, `length`, `search[value]`, `order[0][column]`, `order[0][dir]`

### GET `/api/v1/audit/filters`
- Returns available values for audit filter dropdowns.
- Response shape:
	- `users`: string[]
	- `actions`: string[]

### GET `/api/v1/audit/export`
- Export audit rows as CSV.

---

## Modules

### POST `/api/v1/modules/upload`
- Upload a PowerShell module.

### GET `/api/v1/modules`
- List available modules.

### DELETE `/api/v1/modules/delete`
- Delete a module.

---

## Properties

### GET `/api/v1/properties`
- List all properties.

### POST `/api/v1/properties`
- Create a property.

### GET `/api/v1/properties/{id}`
- Get property details.

### PUT `/api/v1/properties/{id}`
- Update a property.

### DELETE `/api/v1/properties/{id}`
- Delete a property.

---

## Configuration Models

### POST `/api/v1/configuration_models`
- Create a configuration model (admin only).

### GET `/api/v1/configuration_models`
- List all models.

### GET `/api/v1/configuration_models/{id}`
- Get model details.

### PUT `/api/v1/configuration_models/{id}`
- Update a model (admin only).

### DELETE `/api/v1/configuration_models`
- Delete one or more models (admin only).

> **Creating or deleting configuration models is restricted to administrators** (the `admin` role). This prevents low-privileged users from poisoning or removing configuration MOFs that are served to DSC nodes. `PUT` (update) and the model **upload** path are also admin-only.

---

## SAML

### GET `/api/v1/saml/userinfo`
- Get SAML info for the current user.

### GET `/api/v1/saml/enabled`
- Get SAML enabled status.

### GET `/api/v1/saml/config`
- Get SAML config (admin).

### PUT `/api/v1/saml/config`
- Update SAML config (admin).

### POST `/api/v1/saml/upload_sp_keycert`
- Upload SAML SP key/cert (admin).

---

## Error Groups

Groups DSC report errors by a normalized fingerprint so repeated occurrences of the same problem collapse into a single tracked issue. Errors are extracted from the `status_data` JSON of each report and classified into categories. Each group carries detection flags (spike / new / after-deployment) and a trend.

### GET `/api/v1/error_groups`
- List error groups, ordered by node count then most recently seen.
- Query params supported:
	- `status=<open|known|resolved>`: filter by status.
	- `category=<name>`: filter by category.
	- `since=<YYYY-MM-DD|ISO datetime>`: only groups first seen at or after this time.
	- `min_nodes=<n>`: only groups affecting at least `n` distinct nodes.
	- `tag=<key:value>`: only groups affecting a node carrying that tag. Repeatable.
	- `limit=<n>` (default `20`, max `200`) and `offset=<n>`: pagination.
- Response: `{ "groups": [ ... ], "total": <n>, "offset": <n>, "limit": <n> }`.
- Each item has `fingerprint`, `category`, `resource_type`, `sample_message` (HTML-escaped), `first_seen`, `last_seen`, `first_config_version`, `status` (`open`/`known`/`resolved`), `status_changed_by`, `status_changed_at`, `note`, `node_count`, and the detection fields: `spike`, `new`, `after_deployment`, `trend` (`rising`/`stable`/`falling`), `node_count_last_hour`, `node_count_prev_hour`, `detection_alerted`, `detection_suppressed`.

### GET `/api/v1/error_groups/{fingerprint}`
- Get a single error group (same shape as a list item).
- `404` when the fingerprint is unknown.

### GET `/api/v1/error_groups/{fingerprint}/nodes`
- List the affected nodes and their occurrence counters for a group, most recently seen first.
- Query params: `limit` (default `100`), `offset`.
- Response: `{ "nodes": [ { "node_id": "...", "first_seen": "...", "last_seen": "...", "count": <n>, "last_report_id": <id> } ], "offset": <n>, "limit": <n>, "count": <n> }`.

### PUT `/api/v1/error_groups/{fingerprint}`
- **Admin only.** Update a group's triage state.
- Body: `{ "status": "known|resolved|open", "note": "..." }`.
- `status` is required; `note` is optional.
- Returns `204 No Content`. The change is audited (action `error_group.<status>`).
- `404` when the fingerprint is unknown.

---

## Notes
- All endpoints (except login) require a valid JWT in `Authorization: Bearer <token>`.
- Admin endpoints require admin role.
- See [Integrations](Integrations.md) for the API compatibility matrix, the API versioning & breaking-changes policy, and the **minimal role an API token must hold** for the Terraform provider.
- For more details, see the code in `internal/routes/web_routes.go` and related handlers.
