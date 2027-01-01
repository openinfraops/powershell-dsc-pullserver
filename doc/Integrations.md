# Integrations

This page documents the third-party integrations that consume the DSC Pull Server REST API, the compatibility contract between this server and each integration, and the permissions an API token must carry for each one.

Integrations rely on the **API stability** of this server: a change that breaks an integration's requests is a breaking change and must be treated with care (see [API versioning](#api-versioning--breaking-changes)).

---

## Terraform / OpenTofu provider

[Terraform / OpenTofu Provider: `dscpull`](https://github.com/openinfraops/terraform-provider-dscpull) provisions DSC Pull Server nodes declaratively. It manages a single resource, `dscpull_node`, with the full Create / Read / Update / Delete / Import lifecycle, and it authenticates with an API token (`Authorization: Token <api_token>`).

- Provider source: `openinfraops/dscpull`
- Resource: `dscpull_node`
- Authenticated via an [API token](APIv1.md#usage-of-jwt-and-api-tokens) (`Authorization: Token <token>`), not a JWT.

### Endpoints the provider uses

The provider's resource lifecycle maps to the following [`/api/v1`](APIv1.md) endpoints:

| Lifecycle | Endpoint | Auth |
| --- | --- | --- |
| Create | `POST /api/v1/agents/preenroll` | **admin only** |
| Create / Update | `POST /api/v1/agents/{id}/configs` | **admin only** |
| Read | `GET /api/v1/agents` , `GET /api/v1/agents/{id}` | any authenticated user |
| Read (detail) | `GET /api/v1/agents/{id}/configs` , `GET /api/v1/agents/{id}/tags` | any authenticated user |
| Update (tags) | `PUT /api/v1/agents/{id}/tags` , `DELETE /api/v1/agents/{id}/tags` , `PUT /api/v1/agents/bulk/tags` | **admin only** |
| Delete | `DELETE /api/v1/agents/{id}` | **admin only** |

> [Roles & Access](webui/permissions.md) defines two roles: `admin` and `user`. Every write operation of this table is restricted to `admin`.

### Minimal role for the Terraform API token

Because pre-enrollment, configuration links, tag synchronization and node deletion are **admin-only**, the API token used by Terraform must belong to a user with the **`admin`** role to drive the full resource lifecycle. A plain `user`-role token can read agents, configs and tags, but it **cannot** link a configuration, set tags, pre-enroll a node, or delete a node, so Terraform would fail with `401 Unauthorized`/`403 Forbidden` on those operations.

> **The token expires** (2.0.3), at most 365 days after its creation. Terraform then fails with `401` and `Expired API token`. To renew it: create another token on the profile page of the account, change the `token` of the provider (or the variable or the secret that gives it), run `terraform plan`, then revoke the old one. The nodes and the state do not change.

> **Recommendation.** Create a dedicated, non-interactive admin account for Terraform and use only its API token in the provider configuration (`base_url`/`token`). Do not reuse a personal admin's token, and rotate it via the [user tokens endpoints](APIv1.md#users) (`POST /api/v1/users/{id}/tokens`, `POST /api/v1/users/{id}/tokens/{tokenid}/revoke`). Because the server exposes only the `admin` and `user` roles, `admin` is both the **minimum** role that drives the full node lifecycle and the only option — there is no finer-grained read/write role for these specific operations.

---

## API compatibility matrix

The API is versioned by its URL prefix (`/api/v1/`) — see [API versioning](#api-versioning--breaking-changes). The matrix below maps the referenced server version to the provider version that is known to work against it.

### Server → provider compatibility

| DSC Pull Server | Provider version | API prefix | Compatibility |
| --- | --- | --- | --- |
| **v2.0.x** (current: v2.0.2) | **v0.1.0** (planned, not yet released) | `/api/v1` | Compatible (see below) |

> **Provider status.** The Terraform provider (`openinfraops/terraform-provider-dscpull`) is still in development: it currently has **no tagged release**. The mapping above references its intended `v0.1.0`. Once the provider is released, this table is the place to pin the tested server ↔ provider pair, and to record any API change that required a coordinated provider update.

### `internal_dsc_id` contract

The provider is built around an **immutable node identity**, `internal_dsc_id`, as the Terraform resource ID. `agent_id` is treated as a runtime-only identifier that may change (for example `TEMP-*` → GUID after registration).

- **The server gives `internal_dsc_id` since v2.0.1** (#13), in `GET /api/v1/agents`, `GET /api/v1/agents/{id}` and `POST /api/v1/agents/preenroll`. It is a random UUID.
- It stays the same when a pre-enrolled node registers, and when a node registers again under the same name with another `agent_id`. A node that is purged, then enrolled again, gets a new one.
- The nodes that existed before the update got theirs during the migration.

### A name that already exists

`POST /api/v1/agents/preenroll` answers `409` when an active node already has the name (2.0.2). A script that pre-enrols a whole inventory at each run can go on after this answer: the node is already there. To change its tags, use `PUT /api/v1/agents/{id}/tags`.

### Destroy, then create the same node

`DELETE /api/v1/agents/{id}` moves the node to the trash, and the machine keeps its `agent_id`. When the node is pre-enrolled again, its next registration is refused with `403`, unless the setting `reenroll_trashed_nodes` is on (2.0.2). Turn it on for `terraform destroy` then `apply`: the node starts again with the tags of the new pre-enrolment and its new `internal_dsc_id`. See [A node in the trash that is pre-enrolled again](dscpull/security.md#a-node-in-the-trash-that-is-pre-enrolled-again).
- With an older server, the provider **falls back to `agent_id`** and emits a warning. A resource that was created with `agent_id` keeps it in the Terraform state: check how your version of the provider handles the change before you update the server.

---

## API versioning & breaking changes

- The REST API is versioned by URL prefix: `/api/v1/`. The **major version** (`1`) is a stability contract.
- **Additive** changes (new endpoints, new optional JSON fields, new query parameters) are allowed within a major version and do not require a provider change.
- **Breaking** changes (renaming/removing a field or endpoint, changing a field type or semantics, tightening auth on an endpoint) **must not** be introduced silently within `/api/v1/`.

**Security exception.** A behaviour that puts the server at risk can change within `/api/v1/`, without a new major version. The release note must say it in `API changes` and in `Upgrade`, and a parameter must give the former answer back when that is safe. Used so far:

- **v2.0.1**, `GET /api/v1/configuration_models` no longer returns `mof_file` by default (#84). One request of any signed-in user made the server read every version of every MOF and load them all in memory. `content=1` returns them, 50 at most per request.
- **v2.0.2**, `POST /api/v1/users/{id}/active` returns `400` when `active` is missing or unknown (#146). A typing error deactivated the account. No parameter gives the former answer back, because it would close accounts by mistake again.

When any other breaking change is unavoidable, it must:

1. Be recorded in the release note's **`API changes`** section (see the [release-note template](release-notes-template.md)).
2. Bump the API path to a new major version (for example `/api/v2/`) or ship in lockstep with a coordinated provider release.
3. Be communicated to integration maintainers (the [Terraform provider](https://github.com/openinfraops/terraform-provider-dscpull)) before the release.

---

## PowerShell module and scripts

`Connect-DSCPullServer -Token` uses an API token, which expires (2.0.3). To renew it, create another one on the profile page of its account, and change it where the script reads it. Test it, then revoke the old one:

```powershell
Import-Module .\powershell\DSCPullServer\DSCPullServer.psd1
Connect-DSCPullServer -ServerUrl 'https://dsc.example.com' -Token $newToken
Test-DSCPullServerToken
```

A script can also create its next token before the end of the current one, with `POST /api/v1/users/{id}/tokens` and the current token. The answer has `token` and `expires_at`. The administrators get a security notification.

## Zabbix template

A [Zabbix 7.0 template](../contrib/zabbix/zabbix_template.yml) for monitoring the pull server is bundled in this repository. It consumes the unauthenticated [`/health`](dscpull/configuration.md#monitoring-endpoints) endpoint, the gated `/metrics` endpoint, and the authenticated `/api/v1` endpoints.

### Data source and items

| Item (Zabbix key) | Source endpoint | Auth |
| --- | --- | --- |
| `dsc.console.managedagents` | `GET /api/v1/agents` | Token `{$TOKEN_API}` |
| `dsc.console.statistics` | `GET /api/v1/agents?stats` | Token `{$TOKEN_API}` |
| `dsc.pullserver.version.check` | `GET /api/v1/about` | Token `{$TOKEN_API}` |
| `dsc.console.health` | `GET /health` | unauthenticated |
| `dsc.metrics` | `GET /metrics` | Bearer `{$METRICS_TOKEN}` (since 2.0.3) |
| `dsc.console.scheduler.tasks` | `GET /api/v1/scheduler/tasks` | Token `{$TOKEN_API}` (read-only) |

The template exposes derived metric items (compliant/failed/pending node counts, certificate and TLS expiry, report staleness) plus two Discovery rules:

- `DSC Agent Discovery` — creates one item per managed node with its DSC configuration state.
- `DSC Scheduler Task Discovery` — creates one item per scheduled task (`dsc.scheduler.last_status[{#TASK_NAME}]`) holding its last run status.

### Database connection-pool gauges (`dsc_db_pool_*`)

The `/metrics` endpoint also exposes process-level database connection-pool gauges read from the server's `sql.DB` pool. The template maps each of them to a dependent item on the `dsc.metrics` master item:

| Item (Zabbix key) | Prometheus metric | Description |
| --- | --- | --- |
| `dsc.metrics.db_pool_open` | `dsc_db_pool_open_connections` | Open connections in the pool |
| `dsc.metrics.db_pool_in_use` | `dsc_db_pool_in_use` | Connections currently in use |
| `dsc.metrics.db_pool_idle` | `dsc_db_pool_idle` | Idle connections in the pool |
| `dsc.metrics.db_pool_max_open` | `dsc_db_pool_max_open` | Configured maximum open connections |
| `dsc.metrics.db_pool_wait_count` | `dsc_db_pool_wait_count_total` | Times a connection waited for a free one |
| `dsc.metrics.db_pool_wait_duration` | `dsc_db_pool_wait_duration_seconds_total` | Total time spent waiting (seconds) |

These gauges are emitted whether or not the database is reachable, so they are a reliable signal for pool saturation (idle = 0, in-use = max) and for connection starvation (a growing wait count).

### HTTP responses (`dsc_http_responses_total`)

This metric counts the responses of the console, the API and the DSC port since the start of the server, with one line per HTTP code. The template follows two of them:

| Item (Zabbix key) | Prometheus metric | Description |
| --- | --- | --- |
| `dsc.metrics.http_responses_500` | `dsc_http_responses_total{code="500"}` | The server failed, for example a report that could not be stored |
| `dsc.metrics.http_responses_503` | `dsc_http_responses_total{code="503"}` | The server could not read its database, so a node or a user got no answer |

> These two items need a server **2.0.1** or later. An older server does not give these lines, and Zabbix shows the items as "Not supported". A template that is already imported has to be imported again to get them.

### SAML sign-in and certificates (`dsc_saml_*`)

| Item (Zabbix key) | Prometheus metric | Description |
| --- | --- | --- |
| `dsc.metrics.saml_enabled` | `dsc_saml_enabled` | `1` when SAML is enabled |
| `dsc.metrics.saml_signin_open` | `dsc_saml_signin_open` | `1` when SAML sign-in is open. `0` with SAML enabled: the server has no valid metadata of the IdP, or cannot load its own certificate |
| `dsc.metrics.saml_metadata_age` | `dsc_saml_metadata_age_hours` | Full hours since the download of the metadata in use, `0` for a file |
| `dsc.metrics.saml_idp_cert_active` | `dsc_saml_idp_certificate_active` | `1` when the server has a signing certificate of the IdP |
| `dsc.metrics.saml_idp_cert_days` | `dsc_saml_idp_certificate_days_remaining` | Full days left of the one that ends last |
| `dsc.metrics.saml_sp_cert_configured` | `dsc_saml_sp_certificate_configured` | `1` when `sp_key_file` or `sp_cert_file` is set |
| `dsc.metrics.saml_sp_cert_active` | `dsc_saml_sp_certificate_active` | `1` when a SAML certificate of this server is in use |
| `dsc.metrics.saml_sp_cert_days` | `dsc_saml_sp_certificate_days_remaining` | Full days left of this certificate |

These lines are always there. Without a certificate, for example when SAML is disabled, the days are `0` and the "active" line is `0` too: the triggers only fire when it is `1`. The days are negative after the end of the certificate.

> These items also need a server **2.0.1** or later, and the template to be imported again.

### API tokens (`dsc_api_tokens_*`)

| Item (Zabbix key) | Prometheus metric | Description |
| --- | --- | --- |
| `dsc.metrics.api_tokens_active` | `dsc_api_tokens_active` | Tokens that are neither expired nor revoked |
| `dsc.metrics.api_tokens_expiring_soon` | `dsc_api_tokens_expiring_soon` | Active tokens that end within 30 days, or in the last third of a shorter lifetime |
| `dsc.metrics.api_tokens_expiring_urgent` | `dsc_api_tokens_expiring_urgent` | The ones that end within 7 days, or in the last tenth of a shorter lifetime. Also counted above |
| `dsc.metrics.api_tokens_expired_in_use` | `dsc_api_tokens_expired_in_use` | Expired tokens that were still presented in the last 24 hours |
| `dsc.metrics.api_tokens_next_expiry_days` | `dsc_api_tokens_next_expiry_days` | Full days left of the first active token to end, `0` without an active token |

These are numbers only, without a label or an owner: the page Administration > Users gives the names. A token that nobody uses any more keeps the trigger on until it is revoked or ends.

> These items need a server **2.0.3** or later, and the template to be imported again.

### Health (`/health`)

Since 2.0.2, `/health` answers `503` when the database cannot be read. The item `dsc.console.health` of the template accepts `200` and `503`, so the trigger on the status still fires.

> **Import the template again before you update the server to 2.0.2.** The former one only accepts `200`: the item becomes "Not supported" when the database is down, and the trigger on the status does not fire. The new template also works with an older server.

### Host macros

The template declares three empty host macros that **must** be set on the host (or host group) where the template is linked:

| Macro | Description |
| --- | --- |
| `{$HOST_URL}` | Base URL of the DSC admin console, **without a trailing slash** (e.g. `https://dsc.example.com`) |
| `{$TOKEN_API}` | API token with read access to the `/api/v1/*` endpoints (`Authorization: Token <token>`). **It expires** |
| `{$METRICS_TOKEN}` | The value of `web_ui.metrics_token` of the server, for `/metrics`. It does not expire |

Set `{$TOKEN_API}` and `{$METRICS_TOKEN}` as **Secret text** on the host.

> **Update to 2.0.3.** API tokens now expire, `metrics_token` does not. With an API token, `/metrics` would stop on the day that it ends, and nobody would get the warning. The template now reads `/metrics` with `{$METRICS_TOKEN}`. Before you import it again:
>
> 1. Put a strong random value in `web_ui.metrics_token` of the server, and restart it.
> 2. Import the template, then set `{$METRICS_TOKEN}` to this value on the host. Until then, `/metrics` gives nothing and `WARNING - DSC metrics not received` fires.
>
> The former template keeps working until its token ends, 365 days after the update.

**Renew `{$TOKEN_API}`:** sign in with the account of Zabbix, create another token on the profile page, change the macro, then revoke the old token. An expired token gives `WARNING - DSC API data not received`.

> Ensure the token belongs to a user with at least read access to the monitoring data. `GET /api/v1/scheduler/tasks` is **read-only and available to any authenticated user** (admin is not required), so the scheduled-task item and the `DSC Scheduler Task Discovery` rule work with a plain `user`-role token. The mutating scheduler endpoints (`POST .../run`, `GET`/`PUT /api/v1/scheduler/config`) remain admin-only.

> **API-token migration (v1.16).** API tokens are now verified by a single indexed SHA-256 lookup; the legacy bcrypt verification path has been **retired**. On startup, any token created before v1.12 that still has no `token_sha256` digest (i.e. that was never verified since the migration introduced it) is **automatically revoked** and must be **re-created** via the profile page (`/web/profile`). A `{$TOKEN_API}` created after v1.12, or one that has been used since, is unaffected. After upgrading, confirm the Zabbix token still authenticates (`Authorization: Token <token>`); if it returns `401`, issue a new token and update the macro.

### Triggers

The template ships triggers for console health, nodes stuck in a reboot loop, expired/expiring node certificates, web TLS certificate expiry, stale node reports, errors of the server, and database connection-pool health:

- `HIGH - DSC DB pool exhausted` — fires when `in_use >= max_open` (pool saturated).
- `WARNING - DSC DB pool connection wait` — fires when the wait counter changes within 5m.
- `WARNING - DSC DB pool saturated` — fires when `idle = 0` for 5m while connections are in use.
- `WARNING - DSC server errors (HTTP 500)` — fires when the server answered `500` in the last 15m. The reason is in its log.
- `HIGH - DSC server does not answer` — fires when `/health` gave nothing for 5m: the server is stopped or cannot be reached. The other triggers have no data then.
- `WARNING - DSC metrics not received` — fires when `/health` has answered for about 8m but `/metrics` gave nothing for 15m: check the token. The triggers on the metrics, SAML included, are silent then.
- `WARNING - DSC API data not received` — fires when `/health` has answered for about 8m but the API gave nothing for 15m: `{$TOKEN_API}` is expired or revoked (2.0.3).
- `WARNING - DSC API token ends soon`, from 30 days before the end, then `HIGH - DSC API token ends very soon`, from 7 days — for any token, whoever owns it, and later for a short one (2.0.3).
- `HIGH - DSC expired API token still used` — a script or a tool still sends an expired token, and gets `401` (2.0.3).
- `WARNING - DSC SAML sign-in closed` — fires when SAML is enabled but closed in the last three readings of `/metrics`, about 15m. The local accounts still work.
- `WARNING - DSC SAML IdP certificate expiring` — fires from 30 days before the end, and `HIGH - DSC SAML IdP certificate expired or expiring in 7 days` from 7 days before.
- `WARNING - DSC SAML encryption certificate expiring` and `HIGH - DSC SAML encryption certificate expired or expiring in 7 days` — the same for the certificate of this server. The server cannot tell whether the IdP uses it: if yours does not encrypt, leave `sp_key_file` and `sp_cert_file` empty.
- `WARNING - DSC SAML SP certificate cannot be loaded` — fires when a certificate is configured but not usable in the last three readings: a file is missing or not valid. SAML sign-in is closed.
- `WARNING - DSC SAML IdP metadata not renewed` — fires when SAML is open with metadata older than 48h: the IdP does not answer, or the server refuses what it gives. The log has the reason.
- `INFO - DSC SAML assertions cannot be encrypted (no SP certificate)` — SAML works without encryption, over HTTPS. Set the macro `{$SAML_ENCRYPTION_INFO}` to `0` on the host to stop it.
- `HIGH - DSC server unavailable for requests (HTTP 503)` — fires when the server answered `503` in the last 15m. Check the database. Since 2.0.2, the `503` of `/health` counts too.

The two triggers on the HTTP errors resolve by themselves after 15m without a new error. A restart of the server, which puts the counters back to 0, does not fire them.

It also ships a per-task trigger prototype, created by `DSC Scheduler Task Discovery`, that fires `HIGH - DSC scheduler task {#TASK_DISPLAY} failed` whenever a task's last status is `error`.

---

## See also

- [API v1 Endpoints Reference](APIv1.md) — the full list of REST endpoints.
- [Roles & Access](webui/permissions.md) — the `admin` / `user` roles and what each can do.
- [DSC Pull Server configuration](dscpull/configuration.md) — monitoring endpoints, base URL, and server configuration.
