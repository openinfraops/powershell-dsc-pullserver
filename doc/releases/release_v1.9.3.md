# Release v1.9.3

Date: 2026-11-28

Patch release that supersedes the earlier `v1.9.3` tag: it brings the
previously-published fixes (secret encryption, pre-enrollment, DSC regression
tests) together with the scheduler read-only exposure, the per-category log
files, and a stabilization of the SQLite in-memory tests.

> The `v1.9.3` tag was re-pointed onto this revision. Existing users of the
> earlier `v1.9.3` tag (published at the pre-enrollment commit) should upgrade.

## API changes

- **Additive / permission change.** `GET /api/v1/scheduler/tasks` and
  `GET /api/v1/scheduler/tasks/{task}/history` are now **read-only and
  available to any authenticated user** (previously admin-only). The mutating
  endpoints (`POST /api/v1/scheduler/.../run`) and `GET`/`PUT
  /api/v1/scheduler/config` (which may contain secrets) remain admin-only.
- **Additive.** `SchedulerTaskInfo` now exposes an `enabled` field, computed
  server-side from the scheduler configuration (so the page can render the
  enabled state without exposing the secret-bearing configuration to non-admin
  users). The Scheduler web page moved from `/web/admin/scheduler` to
  `/web/scheduler`.

The `GET`/`PUT /api/v1/dsc/settings` endpoints (DSC re-enrollment policy and
certificate rotation) are unchanged; they remain admin-gated.

## Changes

### Feature: CMS secret encryption for configuration values (`[Encrypted]`)

Sensitive values in configuration PSD1 manifests can now be stored in git as
`[Encrypted]<CMS blob>`, protected with a public certificate. Only the pull
server (which holds the private key in `Cert:\LocalMachine\My`) can decrypt
them during compilation.

- `config.json` gains `dsc_pullserver.secret_certificate_file` and
  `dsc_pullserver.secret_certificate_thumbprint`.
- New `init-secret-key` subcommand generates a self-signed
  `CN=dsc-secret-encryption` certificate (RSA), installs it in the
  `LocalMachine\My` store and exports the public `.cer`. Regenerating the key
  invalidates existing `[Encrypted]` values (they must be re-encrypted).
- The compiler is passed `-PublicKeyPath <cert>` (visible argument) and the
  thumbprint via `DSC_SECRET_CERT_THUMBPRINT`; the private key is never placed
  on the command line.
- PowerShell: `Convert-PasswordForDSC` encrypts a value with the public
  certificate; `Compile-Configurations.ps1` resolves `[Encrypted]` values
  recursively via `Unprotect-CmsMessage` into a `SecureString` before invoking
  the DSC Configuration function.

### Fix: keep pre-enrolled nodes in pre-enrollment on configuration receipt

A pre-enrolled node (`waiting_for_registration`, or the legacy `pending_enroll`
value) that receives a configuration no longer flips to `pending_apply` — it
stays in pre-enrollment until it actually registers. The exclusion now also
covers the legacy `pending_enroll` value written by older versions, on the
sync, upload and revert paths.

### UI: DSC settings administration page

A new admin-only **DSC settings** page under the Administration menu pilots the
global DSC re-enrollment policy (`reregistration_mode`) and certificate
rotation settings (`certificate_rotation_enabled`, `certificate_renewal_days`)
that were previously API-only. It is wired through existing admin-gated
`GET`/`PUT /api/v1/dsc/settings` endpoints.

### UI: expose the scheduler task list read-only

The Scheduler menu moved out of the admin tree: any authenticated user can open
`/web/scheduler` and see the scheduled tasks and their run history. Manual
execution and configuration remain admin-only. The page renders the `enabled`
state without exposing the secret-bearing scheduler configuration.

### Feature: split application logs into per-category files

In addition to the combined `dsc-pull-server.log`, the server writes a
dedicated file per area, classified by message prefix:

- `dsc-pull-server-ui.log` — web UI & REST API.
- `dsc-pull-server-dsc.log` — DSC protocol & node-facing traffic.
- `dsc-pull-server-scheduler.log` — scheduler & scheduled tasks.
- `dsc-pull-server-core.log` — startup/shutdown, DB/schema, security, and any
  unclassified message.

Every message also always appears in the combined log. Each file rotates
independently with the existing `enable_log_rotation` / `log_rotate_*` settings,
and log-backup cleanup now runs on the combined log and every category file.
A new `dsc_pullserver.disable_category_logs` setting (default `false`) lets
operators keep only the combined log. See [Log files](../logging.md).

### Fix: stabilize SQLite `:memory:` tests with a shared-cache database

The SQLite in-memory tests used `:memory:` without limiting the connection
pool, so each pooled connection received its own empty database — producing
intermittent `"no such table"` failures when a test ran in isolation. Limiting
the pool with `SetMaxOpenConns(1)` was worse: it deadlocked handlers that need
more than one connection at a time (e.g. `GetAgentsHandler`, the pre-enroll
background compile, the DSC registration flow). The test helpers now use a
shared-cache in-memory database (`cache=shared`), letting the pool grow while
every connection sees the same schema. The `handlers` suite is now
deterministic.

### Tests: DSC route / enrollment / config-query regression coverage

Add non-regression coverage for the DSC pull-server flow: a pre-enrolled TEMP
node that registers is migrated to its real `AgentId` (TEMP row removed, real
agent stored with `pending_apply` + certificate, configuration re-attached),
registration stays accepted when client-cert validation is disabled, and a
checksum mismatch / missing MOF returns `GetConfiguration` instead of an error.

### Fix: suppress a false-positive gosec finding on the certificate CN

The CI `gosec -severity=high` scan flagged `secretEncryptionCN` (the Common
Name of the self-signed certificate used for CMS secret encryption) as a
potential hardcoded credential (G101). It is a certificate name, not a
credential, so the constant is annotated `#nosec G101` and the scan is green
again. No runtime behaviour change.

### Docs: link the log-files page from the main README

The repository's main `README.md` now links `doc/logging.md` (combined and
per-category log files, message prefixes, rotation and the
`disable_category_logs` toggle) from the Quick Navigation section, so the log
files are discoverable from the root README and not only from the docs home.

## Impacted files

- `handlers/register.go`
- `handlers/agent_tags_api.go`, `handlers/agent_preenroll_api.go`
- `handlers/scheduler_config_api.go`, `handlers/web_scheduler_config.go`
- `internal/db/scheduler_history.go`
- `internal/routes/web_routes.go`
- `internal/schema/appconfig.go`
- `internal/logs/logfile.go`
- `internal/db/reboot_test.go`
- `secret_key.go`
- `handlers/*_test.go` (register, monitoring, audit_sensitive,
  scheduler_noregression, agent_tags, agent_identity_audit, error_groups,
  reregistration_policy, dsc_noregression, testdb)
- `internal/db/*_test.go` (reboot, testdb)
- `templates/menu.tmpl`, `templates/dsc_settings.tmpl`, `web/dsc_settings.js`,
  `web/scheduler_config.js`
- `powershell/DSCConfigurationRepo/...` (secret encryption helpers)
- `build/version.json`
- `README.md`
- `doc/Configuration.md`, `doc/installation.md`, `doc/syslog.md`,
  `doc/logging.md`, `doc/README.md`, `doc/APIv1.md`, `doc/Integrations.md`,
  `doc/dscpull/configuration-repo.md`
- `.gitignore`
- `doc/release_v1.9.3.md`
