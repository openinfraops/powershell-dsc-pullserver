# Log files & log rotation

The server writes its application logs to files **next to the executable** (same
directory as `config.json`). It keeps a **combined** log for backward
compatibility and existing tooling, and also splits messages into
**per-category** files so you can follow a specific area without digging through
everything.

| File | Content |
|---|---|
| `dsc-pull-server.log` | Combined log — **all** messages. Always written. |
| `dsc-pull-server-ui.log` | Web UI & REST API. |
| `dsc-pull-server-dsc.log` | DSC protocol & node-facing traffic. |
| `dsc-pull-server-scheduler.log` | Scheduler & scheduled tasks. |
| `dsc-pull-server-core.log` | Startup/shutdown, DB/schema, security, and any message without a recognized category. |

> The service account needs **write** access to the installation directory to
> create/rotate these files (see [Installation](installation.md)).

## What goes in each file

Classification is based on the message **prefix** and is best-effort. A message
that matches no marker is routed to the `core` file, but **every** message also
always appears in the combined log.

| Category | Message prefixes |
|---|---|
| **ui** | `[HTTP]`, `[DSC WebUI]`, `[API]`, `[SEARCH]`, `[ABOUT]`, `[SAML]` |
| **dsc** | `[DSC]`, `[DSC Core Server]`, `[REGISTER]`, `[RECOMPILE]`, `[CERTROTATION]`, `[REREGISTRATION]`, `[IDENTITY]`, `[GETDSCACTION-NODE]`, `[CONFIGURATIONCONTENT]` |
| **scheduler** | `[SCHEDULER]`, `[REPORT CLEANUP]`, `[AGENT PURGE]`, `[CONFIG VERSION CLEANUP]`, `[ERROR DETECTION]`, `[RELEASE CHECK]`, `[INDEX MAINTENANCE]`, `[LOG ROTATION]`, `[CONFIGURATION REPO]` |
| **core** | `[INITDB]`, `[SERVER]`, `[SHUTDOWN]`, `[SERVICE]`, `[APP]`, `[BUILD]`, `[SYSLOG]`, `[SECURITY]`, and any unclassified message. |

## Rotation

Each file rotates **independently** using the same settings:

| `config.json` key | Default | Meaning |
|---|---|---|
| `dsc_pullserver.enable_log_rotation` | `true` | Enable rotation across the combined log and every category file. |
| `dsc_pullserver.log_rotate_max_size_mb` | `10` | Rotate a file when it reaches this size (MB). |
| `dsc_pullserver.log_rotate_max_backups` | `5` | Number of rotated backups to keep per file. |
| `dsc_pullserver.log_rotate_max_age_days` | `30` | Delete rotated backups older than this age (days). |

Rotated files take the form `<file>.YYYYMMDD-HHMMSS`. The log-cleanup task runs on
the combined log **and** every category file, so expired/excess backups are pruned
for all of them.

## Disabling the per-category files

> To keep only the combined log and drop the per-category files, set
> `dsc_pullserver.disable_category_logs: true`.

## Related

- [Forwarding logs to a syslog server](syslog.md) — optional RFC 5424 syslog output (UDP/TCP/TCP+TLS). The syslog output is separate from the local files and forwards the same application messages.
- [Configuration reference](Configuration.md) — per-key reference of every `config.json` section.
- [Installation](installation.md) — service-account permissions, troubleshooting, log rotation.
