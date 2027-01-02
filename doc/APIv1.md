# API v1 Endpoints Reference

This document lists the REST endpoints exposed under `/api/v1/` by the DSC Pull Server. It covers user, agent, configuration, module, property, SAML, and authentication management.

---

## Authentication

### POST `/api/v1/login`
- Authenticates a user and opens a console session. The session is in the cookie `jwt_token` (`HttpOnly`), not in the body. A script should use an API token instead.
- Body: `{ "username": "...", "password": "..." }`
- Response: `{ "expires_at": int, "session_expires_at": int, "session_max_expires_at": int, "session_idle_minutes": int }`. Dates are Unix timestamps in seconds.
- Returns `413` for a body over 8 KiB, `400` for a user name over 255 bytes.

> **Brute-force protection:** this endpoint is rate-limited per client IP. After **5 failed attempts** on the same account, or **20** in all, within a **15-minute window**, further attempts from that IP return **HTTP 429** with `Retry-After: 900`. A successful login clears only the failures of the same account from that IP.

### POST `/api/v1/session/refresh`  (new in 2.0.0-rc3)
- Renews the console session of the caller. **Session cookie only**, any role, same-origin requests only. A request with an `Authorization` header is refused: API clients keep their own token.
- No request body.
- Sets a new session cookie and returns `{ "expires_at": int, "session_expires_at": int, "session_max_expires_at": int, "session_idle_minutes": int, "role": "..." }`. Dates are Unix timestamps in seconds. The role is read again from the database.
- The renewal never goes past the absolute maximum (`web_ui.session_max_hours` after the login).
- Returns `401` when the session has expired, has reached its absolute maximum, or belongs to an inactive user. See [Authentication](webui/authentication.md).

#### Usage of JWT and API Tokens

After successful login, include the JWT in the `Authorization` header for all protected API requests:

```
Authorization: Bearer <your-jwt-token>
```

Alternatively, you can use an API token (created via the user tokens endpoints) in the same header:

```
Authorization: Token <your-api-token>
```

Every API token has an expiry date since 2.0.3, at most 365 days after its creation. After it, the answer is `401`, with the text `Expired API token`. See [API tokens](webui/authentication.md#api-tokens) to renew one.

Both JWT and API tokens grant access to the API according to the user's permissions. Never share your tokens. Tokens should be sent with every request to endpoints that require authentication.

---

## Return codes

### What each code means

| Code | Meaning | What to do |
|---|---|---|
| `200` | Done. The body holds the result | – |
| `201` | Created | – |
| `202` | Accepted: the work continues in the background | Check the result later |
| `204` | Done, nothing to return | – |
| `400` | The request is not valid: field missing, wrong format, unknown value | Correct the request |
| `401` | You are not signed in: no token, or a token that is wrong, expired or revoked, or an inactive account | Sign in again or change the token |
| `403` | You are signed in, but **you are not allowed** to do this | Use an account with the right role |
| `404` | The object does not exist. Also the answer for an address, or a method, that the API does not have | Check the identifier, the address and the method |
| `409` | You are allowed, but **not right now**: the current state prevents it, or the change needs a confirmation | Read the message, then solve the conflict or confirm |
| `413` | The body is too large (sign-in only) | – |
| `429` | Too many failed sign-ins | Wait for the time given in `Retry-After` |
| `500` | The server failed. The detail is in its log, not in the answer | Read the log of the server |
| `503` | The server cannot check the session because the database does not answer | Try again later |

An error is a short text, except the `409` that ask for a confirmation: they return JSON.

Every route that needs a sign-in can answer `401`, `500` and, with a console session, `503`.
Every route reserved to the administrators answers `403` to the other users. The tables below do
not repeat them.

When `rollout_console_only` is on (2.0.1, off by default), the routes that release a ring or change
the groups, their rules, the accounts and the SAML settings answer `403` to an API token and to `Authorization: Bearer`. The
list is in [Release from the console only](dscpull/rollout.md#release-from-the-console-only-201).

### `409`: conflict or confirmation

| Route | Reason | How to continue |
|---|---|---|
| `PUT /users/{id}`, `DELETE /users/{id}`, `POST /users/{id}/active` | It would remove the last active administrator | Give the role to another account first |
| `POST /users/{id}/password`, `POST /my/password` | The account signs in with SAML (2.0.3) | Change the password at the identity provider |
| `POST /agents/preenroll`, `PUT /agents/{id}/tags`, `PUT /agents/bulk/tags` | The tag would match the rules of several rings | Send `confirm_overlap: true` |
| `POST /agents/preenroll` | An active node already has this name (2.0.2) | Move the node to the trash first |
| `PUT /groups/{id}`, `PUT /groups/rules/{ruleId}` | Nodes would move to another ring (`would_move` gives how many) | Send `confirm_change: true` |
| `DELETE /groups/{id}` | Another ring depends on this one | Remove that dependency first |
| `POST /rollout/gates/{id}/force` | A configuration was published at the same moment | Check the ring, then try again |
| `POST /rollout/gates/{id}/approve` | The ring is not waiting for an approval, has no node, or a configuration was published at the same moment | Check the state of the ring |
| `POST /rollout/gates/{id}/unapprove` | There is no approval to cancel, or a node already received the version | – |
| `POST /agents/{id}/approve-reregistration` | The node presented another certificate since | Read the new certificate and approve again |
| `PUT /dsc/settings` | The change would quarantine nodes, or concerns SAML accounts with a mutable identifier | Send the confirmation count given in the answer |
| `POST /modules/upload` | This module and version already exist | Delete it first, or upload another version |
| `DELETE /modules/delete` | A current configuration still needs the module | Publish these configurations without it first |
| `PUT /configuration_models/{id}` | The `id` is an old version, or another configuration has the new name | Use the `id` of the current version, or another name |
| `POST /agents/{id}/recompile` | No configuration repository is set | Set it on the Scheduler page |
| `POST /scheduler/…/run` | The task is already running | Wait for its end: `GET /scheduler/tasks` |
| `POST /scheduler/configuration-repo/stop` | No synchronisation runs, or it is starting or already importing | Look at `can_stop` in `GET /scheduler/tasks` |

### Codes of each route

The paths start with `/api/v1`. "OK" is the code of a success.

| Route | OK | Errors |
|---|---|---|
| **Sign-in** | | |
| `POST /login` | `200` | `400`, `401`, `413`, `429` |
| `POST /logout` | `204` | – |
| `POST /session/refresh` | `200` | – |
| **Users and tokens** | | |
| `GET /users`, `GET /user_roles` | `200` | – |
| `GET /users/{id}` | `200` | `404` |
| `POST /users` | `200` | `400` |
| `PUT /users/{id}` | `200` | `400`, `409` |
| `DELETE /users/{id}` | `204` | `409` |
| `POST /users/{id}/active` | `204` | `400`, `409` |
| `POST /users/{id}/password` | `204` | `400` when the password does not meet the rules, `403` for your own account, `404`, `409` for a SAML account |
| `GET /my` | `200` | `404` |
| `POST /my/password` | `204` | `400`, `403` with an API token, `409`, `429` |
| `GET /tokens` | `200` | – |
| `GET /users/{id}/tokens` | `200` | `403` for the tokens of someone else |
| `POST /users/{id}/tokens` | `200` | `400`, `403`, `409` |
| `POST /users/{id}/tokens/{tokenid}/revoke`, `DELETE /users/{id}/tokens/{tokenid}` | `204` | `403` |
| **Nodes** | | |
| `GET /agents`, `GET /agents/export` | `200` | `400` for a filter that is not valid |
| `GET /agents/{id}` | `200` | `404` |
| `DELETE /agents/{id}`, `POST /agents/{id}/restore`, `POST /agents/{id}/purge` | `200` | `404` |
| `POST /agents/preenroll` | `200` | `400`, `409` |
| `POST /agents/{id}/recompile` | `202` | `404`, `409` when no configuration repository is set |
| `PUT /agents/{id}/maintenance`, `PUT /agents/{id}/persistent` | `200` | `400`, `404` |
| `POST`, `DELETE /agents/{id}/rotate-certificate` | `200` | `400`, `404` |
| `POST /agents/{id}/approve-reregistration` | `200` | `400`, `404`, `409` |
| `POST /agents/{id}/reject-reregistration` | `200` | `404` |
| `POST /agents/{id}/reregistration-window` | `200` | `400`, `404` |
| `GET /agents/{id}/configs` | `200` | – |
| `POST /agents/{id}/configs` | `201` | `400` |
| `DELETE /agents/{id}/configs` | `204` | `400` |
| `GET /agents/{id}/tags`, `GET /agents/tags/options` | `200` | – |
| `PUT /agents/{id}/tags` | `204` | `400`, `409` |
| `DELETE /agents/{id}/tags` | `204` | `400` |
| `GET /agents/{id}/group`, `GET /agents/{id}/audit` | `200` | – |
| `PUT /agents/{id}/group` | `204` | `400` |
| `GET /agents/{id}/reports`, `GET /agents/{id}/reports/export` | `200` | – |
| `GET /agents/{id}/reports/latest`, `GET /agents/{id}/reports/{jobid}` | `200` | `404` |
| `POST /agents/bulk/recompile`, `/bulk/trash`, `/bulk/restore` | `200` | `400` |
| `PUT /agents/bulk/tags` | `200` | `400`, `409` |
| **Configurations** | | |
| `GET /configuration_models` | `200` | `400` when `limit` or `offset` is not valid, or for `content=1` without a `limit` of 50 at most |
| `GET /configuration_models/{id}`, `/{id}/download` | `200` | `400`, `404` |
| `GET /configuration_models/{id}/detail` | `200` | `404` |
| `GET /configuration_models/{id}/diff` | `200` | `400`, `404` |
| `POST /configuration_models` | `201`, or `200` when the MOF is the same as the current one | `400` |
| `PUT /configuration_models/{id}` | `200` | `400`, `404`, `409` for an old version or a name already used |
| `POST /configuration_models/{id}/revert` | `200` | `400`, `404` |
| `DELETE /configuration_models?id=` | `200` | `400`, `403` when a node uses the configuration, `404` |
| **Modules** | | |
| `GET /modules`, `GET /modules/{name}` | `200` | – |
| `POST /modules/upload` | `200` | `400`, `409` |
| `DELETE /modules/delete?id=` | `200` | `400`, `404`, `409` |
| **Rings** | | |
| `GET /groups`, `/groups/overlaps`, `/groups/orphaned`, `/groups/orphaned/members` | `200` | – |
| `GET /groups/{id}` | `200` | `400`, `404` |
| `GET /groups/{id}/members`, `GET /groups/{id}/rules`, `POST /groups/{id}/sync` | `200` | `400` |
| `POST /groups`, `POST /groups/{id}/rules` | `200` | `400` |
| `PUT /groups/{id}`, `DELETE /groups/{id}` | `204` | `400`, `404`, `409` |
| `PUT /groups/rules/{ruleId}` | `204` | `400`, `409` |
| `DELETE /groups/rules/{ruleId}` | `204` | `400` |
| **Rollout** | | |
| `GET /rollout` | `200` | – |
| `GET /rollout/gates/{id}/events`, `GET /rollout/groups/{id}/dependencies` | `200` | `400` |
| `POST /rollout/gates/{id}/force`, `/approve`, `/unapprove` | `200` | `400`, `409` |
| `POST /rollout/gates/{id}/freeze`, `/unfreeze` | `200` | `400` |
| `PUT /rollout/groups/{id}/policy`, `PUT /rollout/pause` | `200` | `400` |
| `POST /rollout/groups/{id}/dependencies` | `200` | `400` |
| `DELETE /rollout/groups/{id}/dependencies/{depId}` | `204` | `400` |
| **Settings and tasks** | | |
| `GET /dsc/settings`, `GET /scheduler/config`, `GET /saml/config` | `200` | – |
| `PUT /dsc/settings` | `200` | `400`, `409` |
| `GET /authentication/settings` | `200` | – |
| `PUT /authentication/settings` | `200` | `400` |
| `PUT /scheduler/config` | `204` | `400` |
| `PUT /saml/config`, `POST /saml/upload_sp_keycert` | `204` | `400` |
| `POST /dsc/settings/persistent-rule/apply`, `/non-persistent-rule/apply` | `200` | `400` |
| `GET /saml/enabled` | `200`, without a sign-in | – |
| `GET /saml/userinfo` | `200` | `401` without a SAML session |
| `GET /scheduler/tasks`, `GET /scheduler/tasks/{task}/history` | `200` | – |
| `POST /scheduler/…/run` | `202` | `400` when the setting that the task needs is missing, `409` when the task is already running |
| `POST /scheduler/configuration-repo/stop` | `202` | `409` when there is nothing to stop |
| **Monitoring and audit** | | |
| `GET /audit`, `/audit/export`, `/audit/export/json` | `200` | `400` for a filter that is not valid |
| `GET /audit/filters`, `GET /drift_events`, `GET /search`, `GET /about` | `200` | – |
| `GET /notifications`, `/notifications/summary` | `200` | – |
| `PUT /notifications/{id}` | `200` | `400`, `404` |
| `GET /error_groups` | `200` | `400` for a filter that is not valid |
| `GET /error_groups/{fingerprint}` | `200` | `404` |
| `GET /error_groups/{fingerprint}/nodes` | `200` | – |
| `PUT /error_groups/{fingerprint}`, `/archive` | `204` | `400`, `404` |
| **Properties** | | |
| `GET /properties` | `200` | – |
| `GET /properties/{id}` | `200` | `404` |
| `POST /properties` | `200` | `400` |
| `PUT /properties/{id}`, `DELETE /properties/{id}` | `204` | `400` |

### Answers that can surprise a client

- **A list for an unknown object is empty, not a `404`.** For example, the reports, the tags or the
  configurations of a node that does not exist.
- **A deletion or an update of an unknown identifier can be a success.** `DELETE /users/{id}`,
  `DELETE /groups/rules/{ruleId}`, `DELETE /properties/{id}` and the revocation of a token do not
  check that the object exists.
- **Some errors of the request are returned as a `500`:** a user with an e-mail that already
  exists, and a ring with a name that already exists.
- **An action on several nodes answers `200` even if some of them failed.** Read `failed` and
  `errors` in the answer.
- **`GET /modules/{name}` answers `200` for an unknown module**, with `"available": false`.
- **`GET /my` needs a console session.** An API token gets a `401`.
- **A wrong method answers `404`**, not `405`.

`GET /health` and `GET /metrics` are described in
[Monitoring endpoints](dscpull/configuration.md#monitoring-endpoints).

---

## Users

### GET `/api/v1/users`
- List all users (admin). `active_api_tokens` (2.0.1) is the number of API tokens of the user that are not revoked.

### GET `/api/v1/users/{id}`
- Get user details.

### POST `/api/v1/users`
- Create a user: `{ "first_name", "last_name", "email", "password", "role", "is_active" }`. `role` is `admin` or `readonly`.
- **Without `is_active`, the account is created inactive** and cannot sign in. Send `true`, or activate it later with `POST /api/v1/users/{id}/active`. Before 2.0.3, only the texts `"1"` and `"true"` were accepted, and the boolean got a `400`.
- `400` when the password does not meet the rules (2.0.3): the answer lists the ones that are not met.

### PUT `/api/v1/users/{id}`
- Update a user. `409` when it would remove the last active administrator (role or status); the same applies to the two routes below.

### DELETE `/api/v1/users/{id}`
- Delete a user, with their console sessions and API tokens.

### POST `/api/v1/users/{id}/active`

- Set the required `active` query parameter to `true` or `1` to activate the user, or `false` or `0` to deactivate them. The words are case-insensitive.
- Returns `204` on success. Deactivating a user ends their console sessions.
- Returns `400` if `active` is missing, empty, or unrecognized. The user's state stays unchanged.
- Returns `409` if deactivation would remove the last active administrator.

### POST `/api/v1/users/{id}/password`
- **Admin only.** Set the password of another local account: `{ "new_password": string }`. Ends the console sessions of the account. API tokens stay valid. The user must then choose another password, unless the rule is off.
- `403` for your own account (2.0.3): use `POST /api/v1/my/password`, which needs the current password.
- `400` when the password does not meet the rules, `404` for an unknown account, `409` for an account that signs in with SAML (2.0.3).

### GET `/api/v1/users/{id}/tokens`
- List user's API tokens. Since 2.0.3, with `expires_at` and `last_used_at` (to within an hour, `null` when the token was never used).

### GET `/api/v1/tokens`
- **Admin only** (2.0.3). The tokens that are not revoked, of all the active accounts, the first to end first: `id`, `user_id`, `owner`, `label`, `created_at`, `expires_at`, `last_used_at`, `expired`. Never the token itself.

### POST `/api/v1/users/{id}/tokens`
- Create an API token: `{ "label": string, "expires_in_days": number }`. Since 2.0.3, the token ends after `expires_in_days`, from 1 to the longest lifetime that the administrators allow (365 by default). Without this field, it gets the longest one.
- Returns `{ "token": string, "expires_at": string }`. The token is shown only once. `400` when the lifetime is not allowed, or when the label has more than 255 characters. `409` when the account already has 10 active tokens (2.0.3, `500` before).

### POST `/api/v1/users/{id}/tokens/{tokenid}/revoke`
- Revoke an API token.

### DELETE `/api/v1/users/{id}/tokens/{tokenid}`
- Delete an API token.

---

## Roles & Profile

### GET `/api/v1/user_roles`
- **Admin only.** List available user roles (`user`, `admin`).

### GET `/api/v1/my`
- Get current account info. `source` is `local` or `saml`, and `password_rules` lists the rules of a new password, in words (2.0.3). `password_change_required` is `true` when the session must choose a new password: every other route then answers `403`, except `POST /my/password`, `POST /session/refresh` and `POST /logout`.

### POST `/api/v1/my/password`
- Change one's own password (2.0.3): `{ "current_password": string, "new_password": string }`. Ends the other console sessions of the account. API tokens stay valid.
- Needs a console session: `403` with an API token.
- `400` when the current password is wrong, or when the new one is the same or does not meet the rules. `409` for an account that signs in with SAML. `429` after 5 wrong current passwords in 15 minutes.

### GET `/api/v1/about`
- Readable by any authenticated user. Returns application version details.
- Response: `{ "build_version": "...", "db_version": "...", "release_check_enabled": <bool>, "latest_release": "...", "latest_release_url": "...", "update_available": <bool>, "release_check_ok": <bool> }`.
- When the release-check task is disabled the `latest_release*`/`update_available`/`release_check_ok` block is omitted (`release_check_enabled=false`).

---

## Agents

### GET `/api/v1/agents`
- List all agents.
- Query params supported:
	- `count=1`: return only the total count.
	- `stats` (ex: `/api/v1/agents?stats`): return agent counts by status buckets:
		- `compliant` (`config_apply_state=applied` **and** `state` in `success|ok`)
		- `failed` (`state=failure`)
		- `pending_enroll` (`state=waiting_for_registration`)
		- `pending_apply` (`state=pending_apply`, legacy — no longer used for compliance)
		- `pending_config` (`config_apply_state=pending`)
		- `deployment_up_to_date`, `deployment_pending`, `deployment_failed`, `deployment_drift`, `deployment_quarantined`, `deployment_maintenance`, `deployment_not_enrolled`, `deployment_unknown` (2.0.0-rc3): number of nodes per deployment status. Every node outside the trash is counted in exactly one of them, so they add up to the number of nodes. The dashboard reads these counters.
	- `config_apply_state=<applied|pending|failed|unknown>`: filter by the stored apply state (2.0.0-rc3). `config_apply_state=not_applied` matches everything except `applied`.
	- `node_name=<name>`: filter by exact node name.
	- `has_error_last_report=true|false`: filter by last report error status.
	- `reboot_pending=true|false`: filter by whether the node currently has a reboot pending.
	- `reboot_loop=true`: filter by whether the node is flagged in a reboot loop.
	- `persistent=true|false`: filter by whether the node is marked persistent (re-registration policy).
	- `tag=key:value`: filter by tag.
	- Repeat `tag` multiple times to require all tags with `AND` semantics, for example: `/api/v1/agents?tag=env:prod&tag=role:web`.
- Response objects may include `tags`, returned as a map of tag keys to arrays of values.
- Response objects include `internal_dsc_id` (string, 2.0.1): a random UUID that identifies the node. It never changes, while `agent_id` does when a pre-enrolled node registers or when a node registers again with another id.
- Response objects include the derived reboot state of the node:
	- `reboot_pending` (boolean): whether the node has requested a reboot in its last report.
	- `reboot_pending_since` (string, optional): timestamp of the first report of the current pending streak.
	- `reboot_requested_by` (string, optional): identifier of the resource that requested the reboot, in the form `<ModuleName|SourceInfo>:<ResourceId>`.
	- `reboot_loop` (boolean): whether the node has requested a reboot on N consecutive reports (default 3) over at least M minutes (default 60), i.e. it is stuck in a reboot loop.
	- `reboot_request_count` (integer): number of consecutive reports with the reboot flag set.
- Response objects include the stored apply state (2.0.0-rc3), kept separate from `state`:
	- `config_apply_state` (string): `applied` | `pending` | `failed` | `unknown` — whether the node runs the current target configuration (see `doc/dscpull/rollout.md`).
	- `config_apply_checked_at` (string, optional): timestamp (UTC) of the last `config_apply_state` transition.
- Response objects include `deployment` (object, 2.0.0-rc3), the deployment status shown in the console. It is computed on each request and never stored. Empty fields are omitted; dates are UTC.
	- `status` (string): `up_to_date` | `pending` | `failed` | `drift` | `quarantined` | `maintenance` | `not_enrolled` | `unknown` (no configuration). See `doc/dscpull/rollout.md` for the order of precedence.
	- `reason` (string): why the update is pending. Only set when `status` is `pending`.
	- `config_name` (string): configuration targeted by the node.
	- `target_checksum`, `target_date`: SHA-256 and publication date of the version the node must run.
	- `served_checksum`, `served_at`: last version sent to the node.
	- `applied_checksum`, `applied_at`: last version the node reported as applied.
	- `target_commit`, `served_commit`, `applied_commit` (2.0.1): commit of the configuration repository that each of these versions was compiled from. Omitted for a MOF sent by hand, or when the commit is not known.
	- `last_report_status`, `last_report_at`: result and date of the last report that carried a configuration result.
- The `stats` response additionally includes `reboot_pending` (nodes currently pending a reboot), `reboot_loop` (nodes flagged in a reboot loop) and `pending_config` (nodes whose `config_apply_state` is `pending`) counters.

### POST `/api/v1/agents/preenroll`
- **Admin only.** Pre-enroll an agent before its first registration, giving it a temporary `TEMP-*` id and optionally applying initial tags (e.g. `environment`) that the first configuration compile needs.
- Request body: `{ "node_name": "...", "tags": [ { "key": "...", "value": "..." } ] }`.
- `409` when an active node already has this name, whatever the case (2.0.2). Move the node to the trash first.
- A pre-enrolment that an older version accepted for the name of an active node is not compiled, and is ignored when a machine registers: the [re-registration policy](dscpull/security.md#one-live-node-per-name) of the active node decides (2.0.2).
- If a previous pre-enrolment of this node is in the trash, it is purged and the node starts again, with only the tags of the request and a new `internal_dsc_id` (2.0.1).
- When the node had already registered and is in the trash, its next registration is refused, unless the setting `reenroll_trashed_nodes` is on (2.0.2). See [the re-registration policy](dscpull/security.md#a-node-in-the-trash-that-is-pre-enrolled-again).
- The answer gives the temporary `agent_id` and the `internal_dsc_id` (2.0.1), which the node keeps after its registration.
- The tags supplied here are audited (actor, source IP, applied tags) with the `preenroll` action.
- **Nodes cannot self-tag:** the DSC registration endpoint (`RegisterHandler`, `PUT /PSDSCPullServer.svc/{node}`) never parses or stores tags. Only admins, pre-enrollment, and token/policy rules can set tags.

### GET `/api/v1/agents/{id}`
- Get agent details, with `internal_dsc_id` (2.0.1) as under `GET /api/v1/agents`.
- Response may include `tags`, returned as a map of tag keys to arrays of values.
- Response includes the `deployment` object (2.0.0-rc3); same fields as under `GET /api/v1/agents`.
- Response also includes `force_cert_rotation` (boolean) — set when an admin has requested an ASAP certificate renewal.
- Response includes the derived reboot state of the node (`reboot_pending`, `reboot_pending_since`, `reboot_requested_by`, `reboot_loop`, `reboot_request_count`) — see the same fields under `GET /api/v1/agents`.
- Response includes the re-registration policy fields:
	- `persistent` (boolean): whether the node is pinned and subject to the re-registration policy.
	- `reregistration_window_until` (string, optional): the limit (UTC, RFC3339) of an admin-opened re-registration window (`window` mode).

### POST `/api/v1/agents/{id}/rotate-certificate`
- **Admin only.** Ask the node to rotate its client certificate on its **next** cycle (sets `agents.force_cert_rotation` to `1`). The server then emits `DSC-certificateRotation: True` on the node's next pull, even outside the renewal window and even if the global certificate-rotation setting is off.

### DELETE `/api/v1/agents/{id}/rotate-certificate`
- **Admin only.** Cancel a pending ASAP certificate-renewal request (clears `agents.force_cert_rotation`).

### PUT `/api/v1/agents/{id}/persistent`
- **Admin only.** Mark / unmark a node as **persistent** (sets `agents.persistent`), which subjects it to the re-registration policy.
- Request body: `{ "persistent": true|false }`.
- Unmarking (`false`) also clears any open re-registration window on the node.
- Audited (actor, source IP) with the `agent.persistent` action.

### POST `/api/v1/agents/{id}/approve-reregistration`
- **Admin only.** Approve a node's pending re-registration: the node takes the identity it presented, is marked `needs_recompile` and recompiled.
- Optional body: `{ "certificate_thumbprint": string }`, the certificate being approved. Answers `409` if another one was presented since.
- The response carries the `agent_id` of the node, which changes when it registered again under a new one.
- Returns `404` when no re-registration awaits approval.
- Audited (actor, source IP) with the `agent.approve_reregistration` action.

### POST `/api/v1/agents/{id}/reject-reregistration`
- **Admin only.** Discard a node's pending re-registration. The node keeps its current identity.
- Returns `404` when no re-registration awaits approval.
- Audited (actor, source IP) with the `agent.reject_reregistration` action.

### POST `/api/v1/agents/{id}/reregistration-window`
- **Admin only.** Open a temporary re-registration window for a persistent node (`window` mode), used to allow a one-off re-registration without permanently switching the policy to `allow`.
- Body: `{ "hours": N }` (from now) **or** `{ "until": "RFC3339" }` (absolute limit). Exactly one is required.
- Sets `agents.reregistration_window_until`; a re-registration is accepted while `now <=` that limit.
- Returns `400` when the current `dsc_settings.reregistration_mode` is not `window`: a window is only honored in `window` mode, so opening one under any other mode would silently have no effect (the UI hides the action accordingly).
- Audited (actor, source IP) with the `agent.reregistration_window` action.

### GET `/api/v1/agents/{id}/configs`
- List configs assigned to the agent.

### POST `/api/v1/agents/{id}/configs`
- **Admin only.** Add a config to the agent.

### DELETE `/api/v1/agents/{id}/configs`
- **Admin only.** Remove a config from the agent.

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

### POST `/api/v1/agents/{id}/recompile`
- **Admin only.** Trigger the compilation of a node in the background, whatever `compile_configuration_on_node_registration` is (2.0.1). The node has `needs_recompile` until it is compiled: the mark stays when the compilation fails, and the reason is in the log. `409` when no configuration repository is set.

### POST `/api/v1/agents/{id}/restore`
- **Admin only.** Restore a trashed node back to the active list.

### POST `/api/v1/agents/{id}/purge`
- **Admin only.** Force-purge a trashed node (bypasses the retention window) and its reports.

### PUT `/api/v1/agents/{id}/maintenance`
- **Admin only.** Enter or exit maintenance for a node.
- Body: `{ "maintenance": boolean, "reason": string }`. `reason` is required when entering maintenance (else `400`). A node in maintenance keeps the version of its configuration that it runs, and never gets a new one. See [Maintenance of a node](webui/nodes.md#maintenance-of-a-node).
- Audited (`agent.maintenance.enter` / `agent.maintenance.exit`).

### GET `/api/v1/agents/export`
- **Admin only.** Export agents as CSV. Mirrors the `GET /api/v1/agents` filters (`node_name`, `deleted`, `has_error_last_report`, `stale`, `cert_at_risk`, `tag=key:value`).
- Four columns were added in 2.0.0-rc3, after `config_apply_checked_at`: `deployment_status`, `deployment_reason`, `last_report_status`, `last_report_at`. Read the columns by header name, not by position. The values are those of the `deployment` object of `GET /api/v1/agents`.

### GET `/api/v1/agents/tags/options`
- List the distinct tag keys and values, for the tag-filter dropdowns.

### POST `/api/v1/agents/bulk/recompile`
- **Admin only.** Trigger recompilation for a list of nodes, one after the other. When no configuration repository is set, `processed` is `0` and `errors` gives the reason.
- Body: `{ "agent_ids": [ "..." ] }`.

### POST `/api/v1/agents/bulk/trash`
- **Admin only.** Move a list of nodes to the trash.
- Body: `{ "agent_ids": [ "..." ] }`.

### POST `/api/v1/agents/bulk/restore`
- **Admin only.** Restore a list of trashed nodes.
- Body: `{ "agent_ids": [ "..." ] }`.

### GET `/api/v1/agents/{id}/reports/export`
- Export a node's reports as CSV.

---

## Security Notifications

### GET `/api/v1/notifications/summary`
- Readable by any authenticated user. Returns a summary of the unacknowledged security notifications (counts per level).

### GET `/api/v1/notifications`
- **Admin only.** List security notifications.

### PUT `/api/v1/notifications/{id}`
- **Admin only.** Acknowledge a security notification (`{ "acknowledged": boolean }`).

---

## Scheduler

The scheduler tasks can be inspected and triggered manually over the API. Every
mutating endpoint is **admin only**.

### GET `/api/v1/scheduler/config`
- **Admin only.** Read the scheduler configuration.

### GET `/api/v1/scheduler/tasks`
- Readable by any authenticated user. Returns the list of registered scheduled tasks with their current configuration.
- Each item carries the task key/name, the configured next run time, an `enabled` flag (derived from config) and a `running` flag, `true` while the task runs on this server (2.0.0). `can_stop` is `true` when the run can be stopped now, and `stopping` once somebody asked for it (2.0.1).

### GET `/api/v1/scheduler/tasks/{task}/history`
- Readable by any authenticated user. Returns the run history of a scheduled task.

### Run a task now
The `POST /api/v1/scheduler/.../run` routes below start the task in the background and answer at once (2.0.0):

- `202` with `{ "status": "started", "task": "<task name>" }`: the task has started.
- `409`: the same task is already running, automatic runs included. Nothing is started.

To know the outcome, read `GET /api/v1/scheduler/tasks` until `running` is `false`, then `last_status` and `last_message`. The full error is in the server log.

### POST `/api/v1/scheduler/cleanup/run`
- **Admin only.** Run the report-cleanup task now.

### POST `/api/v1/scheduler/release-check/run`
- **Admin only.** Run the release-check task now.

### POST `/api/v1/scheduler/configuration-repo/run`
- **Admin only.** Run the configuration-repository sync now.

### POST `/api/v1/scheduler/configuration-repo/stop`
- **Admin only.** Stop the synchronisation that is running, manual or automatic (2.0.1).
- `202` with `{ "status": "stopping", "task": "configuration_repo_sync" }`: the run ends within seconds, with the status `cancelled`. A second call answers the same.
- `409`: no synchronisation runs, or it is starting, or it is importing the configurations. The import is not interrupted.

### POST `/api/v1/scheduler/agent-purge/run`
- **Admin only.** Run the agent-purge task now.

### POST `/api/v1/scheduler/configuration-version-cleanup/run`
- **Admin only.** Run the configuration-version cleanup now.

### POST `/api/v1/scheduler/ephemeral-node-cleanup/run`
- **Admin only.** Run the ephemeral-node cleanup now.

### POST `/api/v1/scheduler/logs/cleanup/run`
- **Admin only.** Run the log-cleanup task now.

### POST `/api/v1/scheduler/index-maintenance/run`
- **Admin only.** Run the database index-maintenance task now.

---

## Search

### GET `/api/v1/search`
- Readable by any authenticated user. Global search across nodes, configurations,
  modules, error groups and properties. Query param: `q=<term>`.

---

## Drift

### GET `/api/v1/drift_events`
- Readable by any authenticated user. List drift events.

---

## DSC Settings

### GET `/api/v1/authentication/settings`
- **Admin only** (2.0.3). The [rules for the passwords](webui/authentication.md#passwords-of-the-local-accounts), the limits on the failed sign-ins and the longest lifetime of an [API token](webui/authentication.md#api-tokens): `{ "password_min_length": <8 to 30>, "password_require_upper": <bool>, "password_require_lower": <bool>, "password_require_digit": <bool>, "password_require_special": <bool>, "password_refuse_personal": <bool>, "password_history": <0 to 24>, "password_max_age_days": <0 to 3650>, "password_change_at_first_sign_in": <bool>, "login_max_attempts": <3 to 100>, "login_max_attempts_per_address": <up to 1000>, "login_window_minutes": <1 to 1440>, "api_token_max_days": <1 to 365> }`.

### PUT `/api/v1/authentication/settings`
- **Admin only** (2.0.3). Same fields. A field left out keeps its value, an unknown one is refused (`400`). Returns the new settings. Each change is audited with the old and the new value.

### GET `/api/v1/dsc/settings`
- **Admin only.** Read the current DSC settings stored in the `dsc_settings` table (single row `id=1`).
- Response: `{ "certificate_rotation_enabled": boolean, "certificate_renewal_days": int, "reregistration_mode": string, "ephemeral_reregistration_mode": string, "default_persistent": boolean, "persistent_name_regex": string|null, "non_persistent_name_regex": string|null, "drift_enabled": boolean|null, "drift_detection_interval_mins": int|null, "drift_transition_threshold": int|null, "drift_period_hours": int|null, "drift_alert_repeat_minutes": int|null, "drift_max_resources_per_report": int|null, "registration_validation_mode": string, "group_deployment_enabled": boolean }`.

### PUT `/api/v1/dsc/settings`
- **Admin only.** Update the DSC settings.
- Body: `{ "certificate_rotation_enabled": boolean, "certificate_renewal_days": int, "reregistration_mode": string, "ephemeral_reregistration_mode": string, "default_persistent": boolean, "persistent_name_regex": string, "non_persistent_name_regex": string, "drift_enabled": boolean|null, "drift_detection_interval_mins": int|null, "drift_transition_threshold": int|null, "drift_period_hours": int|null, "drift_alert_repeat_minutes": int|null, "drift_max_resources_per_report": int|null, "registration_validation_mode": string, "group_deployment_enabled": boolean }`.
- Six more fields are accepted: `quarantine_enabled` (boolean), `saml_allow_mutable_nameid` (boolean), `group_deployment_paused` (boolean), `rollout_membership_refresh_batch` (integer), `rollout_console_only` (boolean, 2.0.1) and `reenroll_trashed_nodes` (boolean, 2.0.2). `group_deployment_paused` can start the global pause, never end it (2.0.2): with `false` during a pause, the other settings are saved, the pause stays, and the answer says `true`. Only `PUT /api/v1/rollout/pause` ends it. **When one of them is absent from the body, its current value is kept** (2.0.0-rc3), so a client that does not know them cannot turn quarantine off or lift the global pause by saving other settings. `rollout_membership_refresh_batch` is still accepted, but has no effect since 2.0.2.
- `certificate_renewal_days` must be `> 0` (otherwise `400`).
- `reregistration_mode` and `ephemeral_reregistration_mode` must each be one of `deny`, `approval`, `proof`, `window`, `allow` (otherwise `400`).
- `registration_validation_mode` must be one of `lax`, `strict` (otherwise `400`).
- Stored in the database — **no service restart required**.
- `default_persistent` (`true` by default) controls whether a **newly registered** node is created persistent (subject to `reregistration_mode`). Existing nodes keep their current value unless overridden per node.
- `persistent_name_regex` (optional, default `""`/`null`) is a RE2 regex applied to `node_name` that **marks** matching nodes persistent (see below). Empty/`null` disables the rule; a non-empty value must be a valid regex (otherwise `400`). Matching is done in Go (RE2, linear-time — no ReDoS).

### POST `/api/v1/dsc/settings/persistent-rule/apply`
- **Admin only.** Apply (or preview) the persistent name rule: mark **persistent** (`agents.persistent = 1`) every **non-persistent** node whose `node_name` matches the rule. The rule only **tightens** — it never un-marks a node.
- Body: `{ "dry_run": boolean, "regex": string }`. Both optional. `regex` defaults to the stored `persistent_name_regex`; `dry_run` (default `false`) only counts matches without writing.
- Response: `{ "matched": int, "applied": int, "dry_run": boolean }`.
- Returns `400` when no rule is configured (neither stored nor provided) or the provided regex is invalid.
- Audited (actor, source IP) with the `agent.persistent_rule_apply` action (only when `dry_run` is `false` and at least one node is applied).

### POST `/api/v1/dsc/settings/non-persistent-rule/apply`
- **Admin only.** Apply (or preview) the **non-persistent** name rule: mark **non-persistent** (`agents.persistent = 0`) every persistent node whose `node_name` matches the rule. The rule only loosens — it never marks a node persistent.
- Body: `{ "dry_run": boolean, "regex": string }`. Both optional; `regex` defaults to the stored `non_persistent_name_regex`; `dry_run` (default `false`) only counts matches without writing.
- Response: `{ "matched": int, "applied": int, "dry_run": boolean }`.
- Returns `400` when no rule is configured (neither stored nor provided) or the provided regex is invalid.
- Audited (actor, source IP) with the `agent.non_persistent_rule_apply` action (only when `dry_run` is `false` and at least one node is applied).

> **Scope:** these settings control server-initiated certificate rotation, the re-registration policy, registration validation and the progressive rollout. `certificate_rotation_enabled` (default `false`) turns on the `DSC-certificateRotation: True` response header for nodes whose certificate is inside the renewal window; `certificate_renewal_days` (default `30`) is that window in days before `certificate_notafter`. `reregistration_mode` (default `deny`) gates re-registration of **persistent** nodes, and `ephemeral_reregistration_mode` (default `approval`) gates re-registration of **non-persistent** (ephemeral) nodes. `default_persistent` (default `true`) makes a **newly registered** node persistent by default, and `persistent_name_regex` (optional) marks matching nodes persistent by name. `registration_validation_mode` (default `strict`) rejects a malformed `AgentId`/empty `NodeName` at registration (`lax` accepts but audits). `group_deployment_enabled` (default `false`) turns on gated deployment by group (progressive rollout). See [Re-registration policy](dscpull/security.md#re-registration-policy) and [Configuration](dscpull/configuration.md).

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
- `decision` is what a node of the ring gets now (2.0.3): `{ "blocked": <bool>, "state": string,
  "reason": string, "outdated": <bool> }`, or `null` while deployment by group is off. `gate` is the
  last evaluation stored by the monitor. They differ when the monitor is stopped, the gate is
  disabled or the deployment is paused: **use `decision` to know whether nodes are held back.**
  `outdated` means that a new evaluation will settle a refusal: the next request of a node, or the
  monitor, makes it. In a ring that froze by itself, a node that failed can still retry.
- Each ring's `gate` object also carries the item-6 approval fields:
  `approved_version`, `approved_by`, `approved_at`, `approved_reason` and a
  derived `approval_pending` (true when the gate is in `manual_wait`).
  `approved_by`/`approved_reason` are omitted for a non-admin caller.
- Each ring's `progress` object also carries `not_enrolled` (count of pre-enrolled
  members, excluded from the denominator — see [rollout.md](dscpull/rollout.md))
  and `not_enrolled_names` (the member names; **admin only**, empty for other
  roles, mirroring `missing_nodes`).
- `progress` also carries `awaiting_first_report` (count of newly registered members
  that have not reported a configuration yet, excluded from the denominator for 24
  hours at most) and `awaiting_first_report_names` (**admin only**, empty for other
  roles).
- Each ring carries two counters that are kept in sync by the rollout monitor:
  `progress` (live, `applied`/`validated`/`total`) and `gate.applied_members`,
  `gate.validated_members`, `gate.total_members` (the materialized `group_gate`
  row, mirrored from the same live numbers every refresh, so a detail page and
  any export read the same counts as the list). `gate.percent` is the **gate's
  own promotion value** (forced to `100` when a ring is open), distinct from the
  ring's validation ratio `validated/total` in `progress`.

### GET `/api/v1/rollout/gates/{id}/events`
- Readable by any authenticated user. Returns the gate event history for a ring,
  newest first (`limit` query param, default `100`, max `500`).

### GET `/api/v1/rollout/groups/{id}/dependencies`
- Readable by any authenticated user. Returns the upstream dependency ring IDs
  of a group.

### POST `/api/v1/rollout/gates/{id}/force`
- **Admin only.** Opens a group's gate for the current version with a mandatory
  non-empty `reason` (`400` otherwise). Version-scoped: when the group moves to
  a newer version the force no longer applies and the gate re-evaluates. Answers
  **409** when a configuration is published at the same moment.
- Body: `{ "reason": string }`.
- Audited (`rollout.gate.force`) and historized in `group_gate_events`.

### POST `/api/v1/rollout/gates/{id}/freeze`
- **Admin only.** Freezes a group's gate (rollback / stop) — its nodes stop
  receiving the config until unfrozen. Mandatory non-empty `reason`.
- Body: `{ "reason": string }`.
- Audited (`rollout.gate.manual_freeze`) and historized.

### POST `/api/v1/rollout/gates/{id}/unfreeze`
- **Admin only.** Clears a manual freeze and re-evaluates the gate at once. The
  ring opens only if its conditions are met. Mandatory non-empty `reason`.
- Body: `{ "reason": string }`.
- Response: `{ "status": string }`, the state of the gate without the freeze
  (`open`, `closed`, `manual_wait`, `frozen` when the failure rate is too high…).
- Audited (`rollout.gate.unfreeze`) and historized (`unfreeze` event).

### POST `/api/v1/rollout/gates/{id}/approve`
- **Admin only.** Releases a `manual` ring that is waiting for approval. The
  ring must evaluate to `manual_wait` (dependencies satisfied, observation
  window elapsed, not frozen, gate enabled), otherwise it answers **409**. It also
  answers **409** when a configuration is published at the same moment.
- Body: `{ "reason": string }` (mandatory, non-empty).
- Version-scoped: the approval applies only to the current configuration version;
  a newer version resets it and the gate returns to `manual_wait`.
- Audited (`rollout.gate.approve`) and historized (`manual_open` event).

### POST `/api/v1/rollout/gates/{id}/unapprove`
- **Admin only.** Recalls a manual promotion approval, returning the ring to
  `manual_wait`.
- Body: `{ "reason": string }` (mandatory, non-empty).
- Answers **409** if there is no active approval for the current version, or if
  at least one node of the ring has already been served the current version since
  the approval (the body names the affected node count) — the version is no
  longer recallable; use **Freeze** instead.
- Audited (`rollout.gate.unapprove`) and historized (`approval_revoked` event).

### PUT `/api/v1/rollout/groups/{id}/policy`
- **Admin only.** Updates a ring's gate policy.
- Body: `{ "promotion_mode": "automatic"|"manual", "promotion_percent": number, "failure_tolerance_percent": number, "observation_minutes": int, "empty_dependency": "block"|"open", "gate_enabled": boolean }`. A field that is absent keeps its value.

### POST `/api/v1/rollout/groups/{id}/dependencies`
- **Admin only.** Adds an upstream dependency edge.
- Body: `{ "depends_on_group_id": int }`.
- A self-dependency or an edge that would create a cycle is rejected with `400`.

### DELETE `/api/v1/rollout/groups/{id}/dependencies/{depId}`
- **Admin only.** Removes an upstream dependency edge.

---

## Groups (deployment rings)

Deployment groups (rings) are created and managed here. Every endpoint in this
section is **admin only**. For the full operator guide (membership, gates,
quarantine, dependencies, matching priority) see
[dscpull/rollout.md](dscpull/rollout.md).

### `GET` / `POST` `/api/v1/groups`
- `GET`: list all groups, ordered by `position`.
- `POST`: create a group. Body: `{ "name": string, "position": int|null }`. The
  name must be unique. An empty name is rejected with `400`; a name that already
  exists answers `500`.

### `GET` / `PUT` / `DELETE` `/api/v1/groups/{id}`
- `GET`: read a group and its policy.
- `PUT`: update the group (`name`, `position`). Answers `409` when nodes would move to
  another ring, until `confirm_change` is `true`.
- `DELETE`: delete the group with its rules, forced assignments, policy and gate
  history. Its nodes are placed again by the remaining rules. Refused with `409`
  while another ring depends on it.

### `GET` / `POST` `/api/v1/groups/{id}/rules` — `PUT` / `DELETE` `/api/v1/groups/rules/{ruleId}`
Membership rules of a ring. A rule has `match_on` (`tag` | `both`), `tag_key`,
`tag_value`, `name_pattern`, `priority` and `enabled`. `match_on=name` is refused
(a node declares its own name, so a name alone is not trustable).

### `GET` `/api/v1/groups/{id}/members`
- The active members of a group (id, name, last communication).

### `GET` `/api/v1/groups/orphaned` — `GET` `/api/v1/groups/orphaned/members`
- The built-in **Orphaned** ring (id `0`) and its members: a node that is tagged
  but matches no rule, served last.

### `POST` `/api/v1/groups/{id}/sync`
- Recomputes the group's membership, marks each member for recompilation and
  starts the compilation in the background.

### `GET` `/api/v1/groups/overlaps`  (new in 2.0.0)
- Lists rings whose matching priority can overlap, flagging a ring whose winner is
  upstream of another matched ring (`group_overlap.high`). This surfaces when two
  rules match the same node; the node lands in the ring with the lowest
  `position`, then the lowest rule `priority`, then the lowest rule `id`.

### `GET` / `PUT` `/api/v1/agents/{id}/group`
- Read / force a node's group. `PUT` body `{ "group_id": int|null, "reason": string }`
  — `reason` is mandatory; `group_id: null` returns the node to rule-based
  membership (audited `group.force.set` / `group.force.clear`).

### `PUT` `/api/v1/rollout/pause`
- **Admin only.** Global pause. Body `{ "paused": boolean }`. Stops all rings and
  Orphaned cleanly without opening any gate (audited `rollout.pause` /
  `rollout.resume`). `paused` is mandatory: `400` without it (2.0.2).
- This is the only way to end the pause (2.0.2).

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

### GET `/api/v1/audit/export/json`
- **Admin only.** Export audit rows as a JSON array. `after_id=<id>` returns only the rows after that one, in ascending order.

---

## Logout

### POST `/api/v1/logout`
- Ends the console session on the server and clears its cookie. Returns `204 No Content`.

## Modules

### POST `/api/v1/modules/upload`
- **Admin only.** Upload a PowerShell module. Multipart form, with a `.nupkg` or a `.zip` in the field `nupkg`. A `.zip` is stored unchanged.
- The name and the version come from the manifest (`.psd1`) at the root of the archive. The version must be written as a text of two to four numbers, such as `1.2.3`: PowerShell is never executed. Other `.psd1` files at the root, such as translated messages, are ignored.
- A `.zip` without a `.psd1` at the root takes them from its file name, cut at the last `_`: `My_Mod_1.0.zip` gives `My_Mod` in version `1.0`.
- `400` when the version is missing or invalid, when several manifests at the root have a version, or when a path in the archive is absolute, contains `..` or `:`, or is present twice. Nothing is stored.
- `400` too when the archive has more than 1000 entries, a file of more than 20 MiB, or more than 64 MiB once decompressed.
- `409` when this module and version already exist.
- `500` when the database refuses the module. Nothing is stored nor audited, and the reason is in the log of the server.

### GET `/api/v1/modules`
- List available modules.

### GET `/api/v1/modules/{name}`
- Readable by any authenticated user. Returns whether a module version is available.
- Query params:
	- `latest=1`: return the highest numeric version (also the default without a version parameter).
	- `version=<v>`: return that specific version unless `latest=1` is set.
- Latest lookups skip unparseable versions. If none are valid, the response is `{ "available": false, "version": "" }`.
- Response: `{ "available": <bool>, "version": "..." }`.

### DELETE `/api/v1/modules/delete`
- **Admin only.** Delete a module.
- Returns `409 Conflict` when a current configuration still needs this name and version: the
  message lists the configurations. A configuration that names the module without a version
  blocks every version of it. Old versions of a configuration do not block it.
- Returns `404` when the module does not exist (2.0.3).

---

## Properties

### GET `/api/v1/properties`
- List all properties.

### POST `/api/v1/properties`
- **Admin only.** Create a property.

### GET `/api/v1/properties/{id}`
- Get property details.

### PUT `/api/v1/properties/{id}`
- **Admin only.** Update a property.

### DELETE `/api/v1/properties/{id}`
- **Admin only.** Delete a property.

---

## Configuration Models

### POST `/api/v1/configuration_models`
- Create a configuration model (admin only). Multipart form, with the MOF in the field `mof_file`. `201` when a version is created, `200` when the MOF is the same as the current one.
- Returns `400` when the file is empty or is not a compiled configuration (it must contain `OMI_ConfigurationDocument`). UTF-8 and UTF-16 are both accepted. Nothing is changed.
- The new version replaces the current one in one step (2.0.3): with a `500`, the current version stays. Uploads of the same configuration at the same moment leave one current version.

### GET `/api/v1/configuration_models`
- List all models. Each model object includes `mof_sha256` (2.0.0-rc3), the uppercase SHA-256 of the stored MOF, computed once at publication so the rollout gate and `GetDscAction` do not re-read and re-hash the blob on every evaluation/node poll.
- **The MOFs are not returned by default since 2.0.1**: the field `mof_file` is absent. To get one MOF, use `/{id}` or `/{id}/download`.
- Query params, all optional:
	- `content=1`: also return the MOF of each version, in base64 in `mof_file`. `limit` is then required, **50 at most** (otherwise `400`): read the next versions with `offset`. A version published or deleted between two pages shifts them: a page can then repeat versions, or skip some after a deletion. For a complete backup, read the list without `content=1`, then each version with `/{id}`.
	- `current=1`: only the current version of each configuration, in the order of their name.
	- `limit=<n>` (greater than 0) and `offset=<n>`: pagination. Without `limit`, every version is returned.
	- `count=1`: only the number of versions, as `{"count": n}`.
- Without `current=1`, the newest version comes first.
- If the server fails while it sends the MOFs, it closes the connection before the end: the JSON is then incomplete and cannot be read.

### GET `/api/v1/configuration_models/{id}`
- Get model details. The object includes `mof_sha256` as above.

### GET `/api/v1/configuration_models/{id}/detail`
- Readable by any authenticated user. Returns the model plus its full version history (all versions sharing the same `original_name`).

### GET `/api/v1/configuration_models/{id}/diff?other={otherID}`
- Readable by any authenticated user. Returns the decoded MOF text of two model versions so the client can render a side-by-side diff.
- `other` is required and must be another configuration-model id.
- Response: `{ "id": <n>, "name": "...", "other_id": <n>, "other_name": "...", "left": "<mof text>", "right": "<mof text>" }`.

### GET `/api/v1/configuration_models/{id}/download`
- Readable by any authenticated user. Downloads the stored MOF as a binary attachment, `Content-Type: application/octet-stream`, `Content-Disposition: attachment; filename="<name>.mof"`.
- `404` when the model does not exist.

### POST `/api/v1/configuration_models/{id}/revert`
- **Admin only.** Restore an earlier version of a configuration as the active one. The currently active version is versioned and the target version is promoted to active; linked nodes are marked `needs_recompile=1`/`state=pending_apply`.
- Response: `{ "status": "reverted", "id": <n>, "name": "<base>" }`, or `{ "status": "already_active", "name": "<base>" }` when the target is already active.
- The change is audited (action `revert`).

### PUT `/api/v1/configuration_models/{id}`
- Publish a new MOF for a configuration (admin only). Multipart form, with the MOF in the field `mof_file`.
- The `id` stays the one of the current version. The previous MOF is kept as an old version, given by `previous_id`, and can be restored with `revert`.
- `name` is optional. Without it, the configuration keeps its name. A new name is stored in lower case, and the history follows it. The nodes linked to the old name are not linked to the new one.
- The author is the authenticated user: the field `uploaded_by` is ignored. The change is audited (action `update`).
- When the MOF and the name are the same as the current ones, the answer is `200` and nothing is changed.
- `400` when the file is missing, empty, or is not a compiled configuration, `404` when the `id` does not exist, `409` when the `id` is an old version or when another configuration has this name. Nothing is changed.
- Before 2.0.1, the previous MOF was lost and the change was not audited.

### DELETE `/api/v1/configuration_models`
- Delete a model (admin only). Query param: `id=<id>`. `403` when a node uses the configuration: it is linked to it, it has the same name and no link, or (2.0.1) it still runs this version, even an old one. `404` when the configuration does not exist (2.0.3).

> **Creating or deleting configuration models is restricted to administrators** (the `admin` role). This prevents low-privileged users from poisoning or removing configuration MOFs that are served to DSC nodes. `PUT` (update) and the model **upload** path are also admin-only.

---

## SAML

### GET `/api/v1/saml/userinfo`
- Get SAML info for the current user.

### GET `/api/v1/saml/enabled`
- Get SAML enabled status.

### GET `/api/v1/saml/config`
- Get SAML config (admin).
- `idp_metadata_status` (2.0.1, read only) describes the metadata of the IdP in use:

| Field | Meaning |
| --- | --- |
| `enabled` | `true` when SAML is enabled in the configuration |
| `active` | `true` when SAML sign-in is open |
| `mode` | `hybrid`, `online` or `offline` |
| `source` | `url` (downloaded), `copy` (local copy, the IdP does not answer), `file` (`idp_metadata_file`), or empty when there is no metadata |
| `downloaded_at` | Date of the download, `null` for a file |
| `valid_until` | End date given by the IdP (`validUntil`), `null` when it gives none |
| `expires_at` | When SAML sign-in closes without new metadata: `valid_until`, or sooner for a copy limited by `idp_metadata_max_age_days`. `null` when there is no limit, and always in the offline mode |
| `signing_certificates` | Certificates that the IdP signs with: `subject`, `thumbprint` (SHA-1), `not_before`, `not_after`, and `days_remaining`: the number of full days left, negative when it is out of date. A sign-in signed with one that is out of date is refused |
| `sp_certificate` | Certificate of this server (`sp_cert_file`), with the same fields, `configured` (a file is set) and `active` (it is in use). Without a certificate in use, `active` is `false`, `days_remaining` is `0` and the dates are `null`. The IdP encrypts its answers with it, when it encrypts them |

  The dates are in UTC (RFC 3339). See [SAML](SAML.md#end-dates).

### PUT `/api/v1/saml/config`
- Update SAML config (admin). `idp_metadata_mode` (optional, 2.0.1) is `hybrid`, `online` or `offline`; another value answers `400`, and its value is kept when it is absent. `idp_metadata_file` (optional, 2.0.1) is the path of the metadata file of the offline mode. When the field is absent, its value is kept; an empty string removes it. `idp_metadata_max_age_days` (optional, 2.0.1) limits the use of the local copy of the metadata; when it is absent, its value is kept, `0` removes the limit, and a negative number answers `400`. The metadata is always downloaded again: when the IdP does not answer, the change is refused with a `500`.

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

### PUT `/api/v1/error_groups/{fingerprint}/archive`
- **Admin only.** Archive or unarchive an error group so it can be hidden from default views.
- Body: `{ "archived": <bool> }`.
- Returns `204 No Content`. The change is audited (action `error_group.archive` / `error_group.unarchive`).
- `404` when the fingerprint is unknown.

---

## Notes
- All endpoints (except login) require a valid JWT (`Authorization: Bearer <token>`) or an API token (`Authorization: Token <token>`).
- Admin endpoints require admin role.
- See [Integrations](Integrations.md) for the API compatibility matrix, the API versioning & breaking-changes policy, and the **minimal role an API token must hold** for the Terraform provider.
- For more details, see the code in `internal/routes/web_routes.go` and related handlers.
