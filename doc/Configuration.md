# Configuration Reference

This page describes all configuration options available in `config.json` for the DSC Admin Console.

> **This page is the exhaustive reference for every `config.json` section** (`database`, `dsc_pullserver`, `web_ui`, `saml`, `syslog`). For a **focused guide to the `dsc_pullserver` block** — mutual-TLS deep dive, secure secret generation and the startup security warnings — see [DSC Pull Server configuration](dscpull/configuration.md). For the syslog output, see [Forwarding logs to a syslog server](syslog.md).

---

## Top-Level Structure

```json
{
  "database": { ... },
  "dsc_pullserver": { ... },
  "web_ui": { ... },
  "saml": { ... },
  "syslog": { ... }
}
```

---

## `database` (object)

| Key        | Type    | Description                                 | Example                |
|------------|---------|---------------------------------------------|------------------------|
| name       | string  | Database name                               | `"dsc"`                |
| driver     | string  | Database driver (`sqlite` or `mssql`)       | `"mssql"`              |
| server     | string  | Database server address                     | `"localhost"`          |
| user       | string  | Database username                           | `"sa"`                 |
| password   | string  | Database password                           | `"Soleil123!"`         |
| port       | int     | Database port                               | `1433`                 |

---

## `dsc_pullserver` (object)

| Key                        | Type    | Description                                         | Example                |
|----------------------------|---------|-----------------------------------------------------|------------------------|
| cert_file                  | string  | Path to SSL certificate                             | `"dsc-dev.local.crt"`  |
| key_file                   | string  | Path to SSL private key                             | `"dsc-dev.local.key"`  |
| enable_https               | bool    | Enable HTTPS                                        | `true`                 |
| enable_client_cert_validation | bool | Always require a client certificate on the DSC endpoint | `true`                 |
| bypass_ca_validation       | bool    | `true` = accept any client cert (no chain/CA check), identify the node by the enrolled thumbprint only. `false` = also validate the chain against the OS system trust store | `true`                 |
| port                       | int     | API server port                                     | `8484`                 |
| registrationKey            | string  | Key for agent registration (DSC)                    | `"AnyString"`          |
| shared_secret              | string  | JWT signing secret (web/API auth). If both are set, `web_ui.shared_secret` takes precedence. | `"pQw8vZ3rT6sJkL2xQ9eBfG7hN1uVtX4yC5zR8aW0sD3mPqE6bH0jKfL9nS2tU7vY1"` |
| enable_report_auto_cleanup | bool    | Enable periodic deletion of old reports             | `false`                |
| report_retention_days      | int     | Keep reports for this number of days                | `90`                   |
| report_cleanup_interval_mins | int   | Cleanup execution interval in minutes               | `1440`                 |
| enable_release_check       | bool    | Enable periodic GitHub latest release check         | `false`                |
| release_check_interval_mins| int     | Release check execution interval in minutes         | `1440`                 |
| enable_log_rotation        | bool    | Enable log file rotation                            | `true`                 |
| log_rotate_max_size_mb     | int     | Rotate log file when size reaches this value (MB)   | `10`                   |
| log_rotate_max_backups     | int     | Number of rotated log backups to keep               | `5`                    |
| log_rotate_max_age_days    | int     | Delete rotated log backups older than this age       | `30`                   |
| disable_category_logs      | bool    | Disable per-category log files (in addition to the combined log) | `false`        |
| enable_configuration_repo_sync | bool | Enable the configuration repository sync (legacy)  | `false`                |
| configuration_repo_url     | string  | Git repository URL (legacy, better set via UI)       | `""`                   |
| configuration_repo_branch  | string  | Branch to sync (legacy)                             | `"main"`               |
| configuration_repo_directory | string | Local checkout directory (legacy)                  | `"data/configuration-repository"` |
| configuration_compiler_script | string | Compiler script path (legacy)                     | `"scripts/Compile-Configurations.ps1"` |
| configuration_powershell_executable | string | PowerShell executable (legacy)              | `"pwsh"`               |
| configuration_repo_username | string  | Git username (legacy, optional)                     | `""`                   |
| configuration_repo_password | string  | Git password/token (legacy, optional)               | `""`                   |
| configuration_repo_sync_interval_mins | int | Sync interval (legacy)                          | `60`                   |
| enable_agent_purge         | bool    | Enable periodic soft-deleted agent purge             | `false`                |
| agent_purge_retention_days | int     | Keep soft-deleted agents for this many days          | `30`                   |
| agent_purge_interval_mins  | int     | Purge interval in minutes                            | `1440`                 |
| enable_configuration_version_cleanup | bool | Enable old configuration version cleanup       | `false`                |
| configuration_version_max_keep | int  | Max configuration versions to keep                   | `10`                   |
| configuration_version_cleanup_interval_mins | int | Cleanup interval in minutes                  | `1440`                 |
| reboot_loop_threshold | int  | Number (`N`) of consecutive reports requesting a reboot before a node is flagged `reboot_loop`. `0`/absent = default `3`. | `3` |
| reboot_loop_window_mins | int  | Minimum minutes (`M`) the reboot streak must span before the loop flag is raised. `0`/absent = default `60`. | `60` |
| enable_error_detection | bool | Enable the periodic error-detection task (spike / new / after-deployment trends) that classifies, groups and alerts on DSC report errors. | `false` |
| error_detection_interval_mins | int | Execution interval of the detection task, in minutes. `0`/absent = default `5`. | `5` |
| error_spike_min_nodes | int | Minimum number (`N`) of distinct nodes reporting the same error within the last hour before it is flagged as a **spike**. `0`/absent = default `5`. | `5` |
| error_spike_percent | int | Percentage (`X`) of active nodes that, if it yields a higher threshold than `N`, replaces `N` for the spike rule. `0`/absent = default `10`. | `10` |
| error_new_window_hours | int | Window (in hours) within which a first-seen error is considered **new**. `0`/absent = default `24`. | `24` |
| error_deployment_window_mins | int | Window (in minutes) after the latest configuration publish in which an error is considered **after-deployment**. `0`/absent = default `60`. | `60` |
| error_fingerprint_daily_limit | int | Hard cap on the number of distinct error fingerprints a single node can introduce per day (prevents DB flooding by a noisy node). `0`/absent = default `1000`. | `1000` |
| error_categories | array | Ordered (first match wins) category rules. When absent, the built-in defaults apply (module_missing, access_denied, credential_decryption, reboot_required, timeout_network, checksum_download, unknown). Each rule: `{ "name": "...", "pattern": "...", "resource_type": "..." }`. | see below |
| error_detection_repeat_minutes | int | Minimum delay between two alerts for the same fingerprint. `0` = no temporal deduplication. | `0` |
| error_detection_grace_minutes | int | Grace period after a node registers during which a new error is not alerted. `0`/absent = default `5`. | `5` |
| enable_index_maintenance | bool | Enable the periodic index-optimization task. Opt-in (default off). SQLite: `PRAGMA optimize` + `REINDEX`. MSSQL: online `ALTER INDEX … REORGANIZE`. | `false` |
| index_maintenance_interval_mins | int | Execution interval of the index-optimization task, in minutes. `0`/absent = default `1440` (1×/day). | `1440` |
| index_maintenance_vacuum | bool | For SQLite only: additionally run `VACUUM` to reclaim free pages (needs an exclusive lock — can stall DSC traffic). Ignored for MSSQL. | `false` |

> **Client certificate validation (DSC endpoint).** When `enable_client_cert_validation` is `true`, the DSC endpoint **always** requires a client certificate. `bypass_ca_validation` only controls the CA/chain validation of that certificate: `true` accepts any certificate (self-signed node certs work, the node is identified by its enrolled thumbprint only — classic DSC model); `false` additionally validates the chain/signature against the **OS system trust store** (`RequireAndVerifyClientCert`) and still checks the enrolled thumbprint. A client certificate requires HTTPS; in pure HTTP mode (`enable_https: false`) no certificate is negotiated. **If `enable_client_cert_validation` is `true` while `enable_https` is `false`, the server refuses to start (fail-closed).**

> **Runtime (DB) settings are not in `config.json`.** Some DSC behaviour — server-initiated certificate rotation (`certificate_rotation_enabled`, `certificate_renewal_days`) and the re-registration policy for persistent nodes (`reregistration_mode`, default `deny`) — is stored in the `dsc_settings` table and adjusted at runtime via `GET`/`PUT /api/v1/dsc/settings`, **without editing `config.json` or restarting**. See [DSC Pull Server configuration](dscpull/configuration.md#settings-stored-in-the-database-not-configjson).

The Git-backed **configuration repository** settings are **stored in the database** (`configuration_repo_settings`) and managed from the **Scheduler administration page** — they are **not** edited in `config.json` (the `configuration_repo_*` keys here are only a legacy migration source imported once). See [Configuration repository (Git) & Scheduler](dscpull/configuration-repo.md) for the full settings reference and the compiler contract.

> **Secure secrets:** generate a strong `shared_secret` and `registrationKey` with [scripts/Generate-SecureKeys.ps1](../scripts/Generate-SecureKeys.ps1). The server emits a `WARN [SECURITY]` at startup if either value is too short, is a known placeholder, or has too little character diversity.

---

## `web_ui` (object)

| Key        | Type    | Description                                 | Example                |
|------------|---------|---------------------------------------------|------------------------|
| cert_file  | string  | Path to SSL certificate                     | `"dsc-dev.local.crt"`  |
| key_file   | string  | Path to SSL private key                     | `"dsc-dev.local.key"`  |
| enable_https | bool  | Enable HTTPS for web UI                     | `true`                 |
| port       | int     | Web UI port                                 | `443`                  |
| shared_secret | string | JWT signing secret for the web/API. Takes precedence over `dsc_pullserver.shared_secret`. | `"pQw8vZ3rT6sJkL2xQ9eBfG7hN1uVtX4yC5zR8aW0sD3mPqE6bH0jKfL9nS2tU7vY1"` |
| trusted_proxies | []string | IPs/CIDRs of trusted reverse proxies. The `X-Forwarded-For` / `X-Real-IP` headers are only honored for the login rate-limiter when the direct peer (`RemoteAddr`) belongs to this list; otherwise they are ignored (prevents brute-force bypass by spoofing a forward header). | `["10.0.0.0/8", "172.16.0.1"]` |
| metrics_token | string | Bearer token protecting `GET /metrics` (Prometheus text). When empty, `/metrics` is **not exposed** (404). When set, the caller must present it via `Authorization: Bearer <token>` or `?token=<token>` (else 401). No node names or secrets are exposed. | `"a-strong-random-token"` |

> **Note:** `web_ui` shares the same configuration structure as `dsc_pullserver` (both use `HTTPConfig`), so it also accepts the certificate/validation/cleanup keys. In practice only `cert_file`, `key_file`, `enable_https`, `port`, `shared_secret`, `trusted_proxies` and `metrics_token` are meaningful for the web/API server.

---

## `saml` (object)

| Key             | Type    | Description                             | Example                |
|-----------------|---------|-----------------------------------------|------------------------|
| enabled         | bool    | Enable SAML authentication              | `true`                 |
| entity_id       | string  | SAML Service Provider Entity ID         | `"https://dsc-dev.local"` |
| idp_metadata_url| string  | IdP metadata URL                        | `"https://login.microsoftonline.com/.../FederationMetadata.xml"` |
| sp_key_file     | string  | Path to SP private key                  | `"sp.key"`             |
| sp_cert_file    | string  | Path to SP certificate                  | `"sp.crt.pem"`         |
| user_mapping    | object  | SAML attribute mapping (see below)      |                        |
| group_mapping   | object  | SAML group mapping (see below)          |                        |

### `user_mapping` (object)

| Key        | Type    | Description                                 | Example                |
|------------|---------|---------------------------------------------|------------------------|
| email      | string  | SAML attribute for email                    | `"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"` |
| sn         | string  | SAML attribute for surname                  | `"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname"`      |
| givenName  | string  | SAML attribute for given name               | `"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname"`    |

### `group_mapping` (object)

| Key         | Type    | Description                                | Example                |
|-------------|---------|--------------------------------------------|------------------------|
| attribute   | string  | SAML attribute for group                   | `"http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"` |
| admin_value | string  | Value for admin group                      | `"e25f7f74-df75-448f-9685-71fd21d35f07"` |
| user_value  | string  | Value for user group                       | `"b79fbf4d-3ef9-4689-8143-76b194e85509"` |

---

## Example `config.json`

```json
{
  "database": {
    "name": "dsc",
    "driver": "mssql",
    "server": "localhost",
    "user": "sa",
    "password": "Soleil123!",
    "port": 1433
  },
  "dsc_pullserver": {
    "cert_file": "dsc-dev.local.crt",
    "enable_https": true,
    "enable_client_cert_validation": true,
    "bypass_ca_validation": true,
    "enable_report_auto_cleanup": false,
    "enable_release_check": false,
    "key_file": "dsc-dev.local.key",
    "port": 8484,
    "registrationKey": "AnyString",
    "release_check_interval_mins": 1440,
    "enable_log_rotation": true,
    "log_rotate_max_size_mb": 10,
    "log_rotate_max_backups": 5,
    "log_rotate_max_age_days": 30,
    "disable_category_logs": false,
    "report_retention_days": 90,
    "report_cleanup_interval_mins": 1440,
    "enable_index_maintenance": false,
    "index_maintenance_interval_mins": 1440,
    "index_maintenance_vacuum": false,
    "shared_secret": "pQw8vZ3rT6sJkL2xQ9eBfG7hN1uVtX4yC5zR8aW0sD3mPqE6bH0jKfL9nS2tU7vY1",
  },
  "saml": {
    "enabled": true,
    "entity_id": "https://dsc-dev.local",
    "idp_metadata_url": "https://login.microsoftonline.com/acee6c11-4aea-4377-8960-8261756492fd/FederationMetadata/2007-06/FederationMetadata.xml?appid=57a31120-f9fb-468f-b078-8c0adbbcd162",
    "sp_key_file": "sp.key",
    "sp_cert_file": "sp.crt.pem",
    "user_mapping": {
      "email": "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
      "sn": "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname",
      "givenName": "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname"
    },
    "group_mapping": {
      "attribute": "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
      "admin_value": "e25f7f74-df75-448f-9685-71fd21d35f07",
      "user_value": "b79fbf4d-3ef9-4689-8143-76b194e85509"
    }
  },
  "web_ui": {
    "cert_file": "dsc-dev.local.crt",
    "enable_https": true,
    "key_file": "dsc-dev.local.key",
    "shared_secret": "pQw8vZ3rT6sJkL2xQ9eBfG7hN1uVtX4yC5zR8aW0sD3mPqE6bH0jKfL9nS2tU7vY1",
    "metrics_token": "",
    "port": 443
  },
  "syslog": {
    "enabled": false,
    "network": "tcp+tls",
    "address": "syslog.example.local:6514",
    "facility": "local0",
    "app_name": "dsc-pull-server",
    "min_level": "info",
    "ca_file": "",
    "client_cert_file": "",
    "client_key_file": "",
    "insecure_skip_verify": false
  }
}
```

---

## Log files

The server writes application logs to files **next to the executable** (same directory as `config.json`). In addition to the combined `dsc-pull-server.log`, it splits messages into **per-category** files so you can follow a specific area without digging through the whole log. See [Log files & log rotation](logging.md) for the full reference (contents, classification, rotation, disabling).

| File | Content |
|---|---|
| `dsc-pull-server.log` | Combined log — **all** messages (kept for backward compatibility and existing tooling). |
| `dsc-pull-server-ui.log` | Web UI & REST API: `[HTTP]`, `[DSC WebUI]`, `[API]`, `[SEARCH]`, `[ABOUT]`, `[SAML]`. |
| `dsc-pull-server-dsc.log` | DSC protocol & node-facing traffic: `[DSC]`, `[DSC Core Server]`, `[REGISTER]`, `[RECOMPILE]`, `[CERTROTATION]`, `[REREGISTRATION]`, `[IDENTITY]`. |
| `dsc-pull-server-scheduler.log` | Scheduler & scheduled tasks: `[SCHEDULER]`, `[REPORT CLEANUP]`, `[AGENT PURGE]`, `[CONFIG VERSION CLEANUP]`, `[ERROR DETECTION]`, `[RELEASE CHECK]`, `[INDEX MAINTENANCE]`, `[LOG ROTATION]`, `[CONFIGURATION REPO]`. |
| `dsc-pull-server-core.log` | Startup/shutdown, DB/schema, security and any message without a recognized category: `[INITDB]`, `[SERVER]`, `[SHUTDOWN]`, `[SERVICE]`, `[APP]`, `[BUILD]`, `[SYSLOG]`, `[SECURITY]`. |

> Classification is based on the message prefix and is **best-effort**: a message without a recognized marker is routed to the `core` file but always also appears in the combined log. Each file rotates independently (same `enable_log_rotation`/`log_rotate_*` settings) and cleanup runs on the combined log and every category file.

> To keep only the combined log and drop the per-category files, set `dsc_pullserver.disable_category_logs: true`.

> For any changes, restart the server to apply new configuration values.

## Related pages

- [Log files & log rotation](logging.md) — the combined and per-category log files, what each contains, rotation settings.
- [Forwarding logs to a syslog server](syslog.md) — optional syslog output (RFC 5424) forwarded to a SIEM/rsyslog/Zabbix.
- [DSC Pull Server configuration](dscpull/configuration.md) — focused guide to the `dsc_pullserver` block: mutual TLS, secure secret generation, startup warnings.
- [DSC Pull Server documentation](dscpull/README.md)
- [WEB UI documentation](webui/README.md)
- [Installation](installation.md)
- [Configuration repository (Git) & Scheduler](dscpull/configuration-repo.md)
