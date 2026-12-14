# DSC Pull Server Configuration

This page describes the expected structure and options of the DSC Pull Server configuration file (`config.json`). The exhaustive reference for **every** section (`database`, `dsc_pullserver`, `web_ui`, `saml`) is in [Configuration.md](../Configuration.md); this page focuses on the `dsc_pullserver` block and the mutual-TLS settings.

## Main Section: `dsc_pullserver`

Example:

```json
{
  "dsc_pullserver": {
    "cert_file": "dsc-dev.local.crt",
    "enable_https": true,
    "enable_client_cert_validation": true,
    "bypass_ca_validation": true,
    "key_file": "dsc-dev.local.key",
    "port": 8484,
    "registrationKey": "AnyString",
    "shared_secret": "{RECOMMANDED_SECRET_VALUE}"
  }
}
```

### Option Descriptions

| Key                              | Description |
|----------------------------------|-------------|
| **cert_file**                    | Path to the server's SSL certificate file. Required for HTTPS. |
| **key_file**                     | Path to the server's private key file. Required for HTTPS. |
| **enable_https**                 | Set to `true` to enable HTTPS. If `false`, the server runs in plain HTTP mode. **The server emits a `WARN` at startup when running over plain HTTP.** In HTTP mode no client certificate is negotiated, so mutual TLS is unavailable. **If `enable_client_cert_validation` is also `true`, the server refuses to start (fail-closed):** it logs an `ERROR [SECURITY]` naming both settings and exits with a non-zero code, rather than running with an mTLS protection that is not actually active. |
| **enable_client_cert_validation** | If `true`, the DSC endpoint **always** requires a client certificate (**mutual TLS**). Recommended for production. `false` disables mutual TLS entirely. |
| **bypass_ca_validation**         | Controls the **CA/chain validation** of the presented client certificate, **not** whether a certificate is required. A client certificate is always required when `enable_client_cert_validation` is `true`, whatever this value: |
|                                  | - `true`: the server accepts any certificate without validating its signature/chain (suitable for **self-signed** node certificates). The node is identified **only** by its enrolled certificate thumbprint. This is the classic DSC model. |
|                                  | - `false`: the server additionally validates the certificate chain/signature against the **OS system trust store** (`RequireAndVerifyClientCert`), **and** still checks the enrolled thumbprint. |
| **port**                         | Port the server listens on (default: `8484`). |
| **registrationKey**              | Key required for agent registration. Set any string value; agents must provide it to register. **The server emits a `WARN` at startup if this value is empty** (no node would be able to register). |

> **Generating secure secrets:** use [scripts/Generate-SecureKeys.ps1](../../scripts/Generate-SecureKeys.ps1) to generate a cryptographically strong `shared_secret` and `registrationKey`. **The server also emits a `WARN [SECURITY]` at startup if either value is too short, is a known placeholder, or has too little character diversity.**

> **⚠️ Configuration-repository credential at rest.** If you use the Git-backed configuration repository, generate `dsc_pullserver.credential_encryption_key` with [scripts/Generate-CredentialEncryptionKey.ps1](../../scripts/Generate-CredentialEncryptionKey.ps1) (it adds the key to `config.json` and refuses to overwrite an existing one). The Git password/token stored in the database is **encrypted at rest** (AES-256-GCM) with this key, and the server **refuses to start if a repository credential is configured but the key is missing**. Rotate the key with the `rotate-credential-key` subcommand. See [Configuration repository (Git) & Scheduler](configuration-repo.md).

### Optional / operational keys

These keys are also accepted in the `dsc_pullserver` block (shared `HTTPConfig` struct). They are documented in [Configuration.md](../Configuration.md) and can be left at their default in a minimal setup:

- **shared_secret**: JWT signing secret for the web/API. `web_ui.shared_secret` takes precedence when both are set. Example (replace with your own strong value): `"{RECOMMANDED_SECRET_VALUE}"`.
- **enable_report_auto_cleanup**, **report_retention_days**, **report_cleanup_interval_mins**: periodic cleanup of old reports.
- **enable_release_check**, **release_check_interval_mins**: periodic GitHub latest-release check.
- **enable_log_rotation**, **log_rotate_max_size_mb**, **log_rotate_max_backups**, **log_rotate_max_age_days**: log file rotation.
- **enable_agent_purge**, **agent_purge_retention_days**, **agent_purge_interval_mins**: periodic purge of soft-deleted agents.
- **enable_configuration_version_cleanup**, **configuration_version_max_keep**, **configuration_version_cleanup_interval_mins**: retention of old configuration versions.
- **enable_ephemeral_node_cleanup**, **ephemeral_node_inactive_days**, **ephemeral_node_cleanup_interval_mins**: periodic **soft-delete** (trash) of inactive **non-persistent** nodes. Opt-in (default off). A node is trashed when it has not communicated for `ephemeral_node_inactive_days` days (default `30`, anchored on `last_communication`). Trashed nodes are kept for the `agent_purge` task to delete definitively. Trigger manually via `POST /api/v1/scheduler/ephemeral-node-cleanup/run` (admin).
- **enable_index_maintenance**, **index_maintenance_interval_mins**, **index_maintenance_vacuum**: periodic index optimization. Opt-in (default off). On **SQLite** it runs `PRAGMA optimize` + `REINDEX` (and `VACUUM` if `index_maintenance_vacuum` is `true` — that needs an exclusive lock and can stall DSC traffic); on **MSSQL** it runs an online `ALTER INDEX … REORGANIZE` (the `vacuum` flag is ignored). Trigger manually via `POST /api/v1/scheduler/index-maintenance/run` (admin).
- **reboot_loop_threshold**, **reboot_loop_window_mins**: reboot-loop detection. A node is flagged `reboot_loop` when it requests a reboot on **N consecutive reports** (default `3`) over at least **M minutes** (default `60`) — see [Reboot pending & loop detection](#reboot-pending--loop-detection).
- **enable_error_detection**, **error_detection_interval_mins**, **error_spike_min_nodes**, **error_spike_percent**, **error_new_window_hours**, **error_deployment_window_mins**, **error_fingerprint_daily_limit**, **error_categories**, **error_detection_repeat_minutes**, **error_detection_grace_minutes**: error classification, grouping and alert detection — see [Error detection](#error-detection).
- **enable_configuration_repo_sync**, **configuration_repo_***: legacy migration source for the Git-backed configuration repository. These are **imported once** and then **stored in the database** (`configuration_repo_settings`), managed from the **Scheduler administration page** — see [Configuration repository (Git) & Scheduler](configuration-repo.md).

## Reboot pending & loop detection

DSC reports tell the server when a resource asked for a reboot (`RebootRequested` in the report, and the per-resource flag inside `StatusData`). The server stores this information and derives a per-node state:

- **`reboot_pending`**: `true` when the node's latest report requested a reboot.
- **`reboot_pending_since`**: timestamp of the first report of the current pending streak (stays fixed until the streak ends).
- **`reboot_requested_by`**: identifier of the latest requesting resource, in the form `<ModuleName|SourceInfo>:<ResourceId>` (fallback to either, or `(unknown)`).
- **`reboot_request_count`**: number of consecutive reports with the flag set.
- **`reboot_loop`**: `true` when the node requested a reboot on **N consecutive reports** over at least **M minutes**. It clears as soon as a report without a request arrives.

The state is updated **in the same transaction** as the report ingest, so the report and the node record never diverge.

**Configurable thresholds** (in the `dsc_pullserver` block, both optional):

```json
{
  "dsc_pullserver": {
    "reboot_loop_threshold": 3,
    "reboot_loop_window_mins": 60
  }
}
```

| Key | Default | Purpose |
|---|---|---|
| `reboot_loop_threshold` | `3` | Number (`N`) of consecutive reports requesting a reboot before the node is flagged `reboot_loop`. |
| `reboot_loop_window_mins` | `60` | Minimum number of minutes (`M`) the streak must span before the loop flag is raised. |

The flags are exposed through the API (`/api/v1/agents`, `/api/v1/agents/{id}`, and `reboot_requested` on `/api/v1/agents/{id}/reports`), the `agents?stats` counters and the `/metrics` endpoint (`dsc_nodes_reboot_pending`, `dsc_nodes_reboot_loop`).

> **Note on `RebootNodeIfNeeded`:** a pending reboot is a *request* made by a resource during a run, not a record of a reboot that actually happened. With `RebootNodeIfNeeded = $true` the LCM reboots the node itself and the next report no longer shows the request; with `$false` (or when the LCM cannot reboot) the node stays pending until someone reboots it. The server does **not** reboot nodes.

## Error detection

The server classifies, groups and alerts on DSC report errors. Each report's per-resource errors are read from the `status_data` JSON, normalized (node names, GUIDs, paths and IPs are masked; `0x…` HRESULT/hex and context numbers are preserved) and collapsed into an **error group** identified by a fingerprint. The fingerprint is the first 8 bytes of the SHA-256 of `resourceType` + normalized message, so the same root problem across many nodes and reports becomes a single tracked issue.

### Categories

Each error is classified into a category by an **ordered, first-match-wins** rule list. When `error_categories` is absent, the built-in defaults apply:

| Category | Meaning |
|---|---|
| `module_missing` | A required module/resource is missing on the node. |
| `access_denied` | An access/authorization error (permissions, credentials to a resource). |
| `credential_decryption` | Credential decryption failed. |
| `reboot_required` | A resource requested a reboot. |
| `timeout_network` | A timeout or network connectivity failure. |
| `checksum_download` | A MOF/module checksum or download integrity failure. |
| `unknown` | Fallback when nothing above matches. |

You can override the list (and its order) with `error_categories` in the `dsc_pullserver` block. Each rule has a `name`, a `pattern` (a regular expression matched against the message) and an optional `resource_type` (matched against the resource type):

```json
{
  "dsc_pullserver": {
    "enable_error_detection": true,
    "error_categories": [
      { "name": "module_missing", "pattern": "not (found|installed|imported)" },
      { "name": "access_denied",   "pattern": "access is denied" },
      { "name": "timeout_network", "pattern": "timed? ?out|network.*unreachable", "resource_type": "MSFT_x" }
    ]
  }
}
```

### Detection rules

When `enable_error_detection` is `true`, a periodic task (default every **5 minutes**) evaluates each group and flags it:

- **Spike** — the number of distinct nodes reporting the group in the last hour is at least `max(error_spike_min_nodes, ceil(error_spike_percent% of active nodes))`.
- **New** — the group was first seen within the last `error_new_window_hours` hours.
- **After-deployment** — the group was first seen with the latest active configuration version, or first appeared within `error_deployment_window_mins` after the latest configuration publish.

For each flagged group, a message is emitted to the **log file** and exposed on the API (`detection_alerted`, `spike`, `new`, `after_deployment`, `trend`). Error groups can also be reviewed and triaged in the web interface; see [Errors](../webui/errors.md). The API is documented in the [API v1 reference](../APIv1.md#error-groups).

### Configuration reference

| Key | Default | Purpose |
|---|---|---|
| `enable_error_detection` | `false` | Enable the periodic detection task. |
| `error_detection_interval_mins` | `5` | Execution interval of the detection task, in minutes. |
| `error_spike_min_nodes` | `5` | Minimum distinct nodes in the last hour for a spike (`N`). |
| `error_spike_percent` | `10` | If `X%` of active nodes exceeds `N`, it replaces `N`. |
| `error_new_window_hours` | `24` | Window (hours) in which a first-seen error is "new". |
| `error_deployment_window_mins` | `60` | Window (minutes) after the latest publish for "after-deployment". |
| `error_fingerprint_daily_limit` | `1000` | Per-node cap on distinct fingerprints introduced per day. |
| `error_detection_repeat_minutes` | `0` | Minimum delay between two alerts for the same fingerprint (`0` = none). |
| `error_detection_grace_minutes` | `5` | Grace period after a node registers during which a new error is not alerted. |
| `error_categories` | built-ins | Ordered, first-match-wins category rules. |

The grouped errors are exposed through the API under `/api/v1/error_groups` (list / detail / nodes / admin triage) — see [API v1 reference](../APIv1.md).

## Settings stored in the database (not `config.json`)

Some DSC behaviour is **not** configured in `config.json` but in the **`dsc_settings` table** (single row, `id=1`). These are adjustable at runtime via the admin API (`GET`/`PUT /api/v1/dsc/settings`) without restarting the service:

| Setting | Default | Purpose |
|---|---|---|
| `certificate_rotation_enabled` | `0` (`false`) | Enables server-initiated certificate rotation (`DSC-certificateRotation: True` header). **Opt-in.** |
| `certificate_renewal_days` | `30` | Renewal window in days before certificate expiration at which the server solicits rotation. |
| `reregistration_mode` | `deny` | Re-registration policy for **persistent** nodes (`#87`): `deny`, `approval`, `proof`, `window`, `allow`. |
| `ephemeral_reregistration_mode` | `approval` | Re-registration policy for **non-persistent (ephemeral)** nodes: `deny`, `approval`, `proof`, `window`, `allow`. Default `approval` on a new install holds the re-registration until an admin approves it; set `allow` to preserve the historical behaviour (free re-registration with no new audit entry). See [Re-registration policy](security.md#re-registration-policy). |
| `default_persistent` | `1` (`true`) | Whether a **newly registered** node is created **persistent** by default (sets `agents.persistent`), i.e. subject to the `reregistration_mode` policy. Existing nodes keep their current value. |
| `persistent_name_regex` | `null` | Optional RE2 regex applied to `node_name` that marks matching nodes **persistent** (`#2`). Only tightens — never un-marks. Applied to new registrations and, on demand, to existing non-persistent nodes (`POST /api/v1/dsc/settings/persistent-rule/apply`). |

In addition, a **per-node** override exists regardless of these settings: an admin can request an ASAP renewal for a specific node from the node page (or `POST` / `DELETE /api/v1/agents/{id}/rotate-certificate`), which sets `agents.force_cert_rotation`. See [Security](security.md).

> **Persistent vs non-persistent nodes.** A node is marked **persistent** via the admin API `PUT /api/v1/agents/{id}/persistent` (sets `agents.persistent`), is created persistent by default when `default_persistent` is on, or matches the optional `persistent_name_regex` rule (#2). **Persistent** nodes are subject to the `reregistration_mode` policy; **non-persistent** (ephemeral) nodes are subject to the `ephemeral_reregistration_mode` policy (default `approval`). New enrollments, `TEMP-*` migrations and empty-name registrations bypass both policies. See [Re-registration policy](security.md#re-registration-policy).

### Reading / setting the renewal window

`certificate_renewal_days` is the **renewal window**, not the certificate's lifetime: it is the number of days **before** `certificate_notafter` at which the server starts soliciting a rotation. The certificate's actual validity period is chosen by the certificate authority (auto-enrolment / GPO / manual request) and is **not** configured server-side. Example:

```bash
# Read current settings
curl -k -H "Authorization: Bearer <jwt>" https://dsc-console:443/api/v1/dsc/settings
# {"certificate_rotation_enabled":true,"certificate_renewal_days":30,"reregistration_mode":"deny","default_persistent":true,"persistent_name_regex":null}

# Enable rotation, widen the window to 45 days, switch the re-registration policy to "proof",
# keep the default "new nodes are persistent", and add a name rule (#2) that marks
# any node whose name starts with "prod-" as persistent.
curl -k -X PUT -H "Authorization: Bearer <jwt>" \
  -H "Content-Type: application/json" \
  -d '{"certificate_rotation_enabled":true,"certificate_renewal_days":45,"reregistration_mode":"proof","default_persistent":true,"persistent_name_regex":"^prod-"}' \
  https://dsc-console:443/api/v1/dsc/settings

# Preview how many non-persistent nodes the stored rule would mark (no write).
curl -k -X POST -H "Authorization: Bearer <jwt>" \
  -H "Content-Type: application/json" \
  -d '{"dry_run":true}' \
  https://dsc-console:443/api/v1/dsc/settings/persistent-rule/apply

# Apply the rule to existing non-persistent nodes.
curl -k -X POST -H "Authorization: Bearer <jwt>" \
  -H "Content-Type: application/json" \
  -d '{"dry_run":false}' \
  https://dsc-console:443/api/v1/dsc/settings/persistent-rule/apply
```

> These settings are editable from the **admin "DSC Settings" page** and through the admin API `GET`/`PUT /api/v1/dsc/settings` (admin-only, `jwtAuthMiddleware + adminOnly`). The per-node "renew now" button (which sets `force_cert_rotation`) and the persistent/`window`/`approve` controls are on the node detail page.

See [Security](security.md) for the certificate-renewal "when", and [MS-DSCPM protocol implementation state](protocol-implementation.md) for the `CertificateRotation` / `GetReports` endpoints.

## Additional Sections

The `database`, `web_ui`, and `saml` blocks are described in [Configuration.md](../Configuration.md). The `web_ui` block shares the same structure as `dsc_pullserver` (both use `HTTPConfig`); in practice only `cert_file`, `key_file`, `enable_https`, `port`, `shared_secret`, `trusted_proxies` and `metrics_token` are meaningful for the web/API server.

## Monitoring endpoints

The web/API server exposes two monitoring endpoints:

### `GET /health`

Unauthenticated (for load balancers, Zabbix and container health checks). Returns JSON:

```json
{
  "status": "ok",
  "version": "1.11.0",
  "db": { "reachable": true },
  "workers": { "alive": true, "running_tasks": 0 }
}
```

- `status` is `ok`, `degraded` (database unreachable) or `unavailable` (process shutting down).
- `workers.alive` is `false` when the process is shutting down **or** the database is unreachable (single-process model).
- `workers.running_tasks` is the count of scheduler tasks currently in `running` state.
- No node names or secrets are exposed.

### `GET /metrics`

Prometheus text format, **protected** by `web_ui.metrics_token`:

- **Empty token (default):** the endpoint is **not exposed** — any request returns `404`.
- **Token set:** the caller must present it via `Authorization: Bearer <token>` or `?token=<token>`; a missing/wrong token returns `401`.

The endpoint reports the build version, database/network health, node counts by compliance state, the number of nodes pending a reboot and flagged in a reboot loop, the stalest node last-report age, the last/next run of each scheduler task, the `401`/`403` HTTP response counters, the web TLS certificate expiry and release-update state. **It exposes no node names or secrets** (only build version, compliance states, scheduler task keys and task statuses).

```bash
# Scrape with a dedicated token (set web_ui.metrics_token in config.json)
curl -H "Authorization: Bearer <token>" https://dsc-console:443/metrics
curl --url "https://dsc-console:443/metrics?token=<token>"
```

> **Production:** always set a strong, random `metrics_token` (generate one with [scripts/Generate-SecureKeys.ps1](../../scripts/Generate-SecureKeys.ps1)) and serve the web UI over HTTPS. Do **not** leave `metrics_token` empty on a publicly reachable server — the endpoint is only safe to publish when the surrounding network already restricts access.

## Related pages

- [DSC Pull Server documentation](README.md)
- [Node registration](registration.md)
- [Security](security.md)
- [MS-DSCPM protocol implementation state](protocol-implementation.md)
- [Configuration repository (Git) & Scheduler](configuration-repo.md)
- [Full configuration reference](../Configuration.md)

---

> Ensure all paths are correct and certificates are valid for secure operation.
