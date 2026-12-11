# Release v1.15.1

Date: 2026-12-12

A hardening and stability patch over `v1.15.0`. It closes the remaining SAST
findings (command injection, CSRF), hardens drift detection and the reports
listing, improves observability (dedicated error log, audited ephemeral
re-registration), fixes the dependency vulnerabilities reported by
`govulncheck` (Go toolchain and `golang.org/x/net`), pins the GitHub Actions to
commits, and raises the version markers to the `1.15.1` line.

## API changes

**Behavior change on an existing endpoint (additive, but affects the default
result set):**

- `GET /api/v1/agents/{id}/reports` — the response now **only includes reports
  with `mof_applied = 1`** by default (the SQL query adds `AND mof_applied = 1`).
  Previously a request without the `mofapplied` filter returned every report,
  including failure/error reports (`mof_applied = 0`). The `mofapplied` query
  parameter is still accepted, but only `mofapplied = 1` yields rows: because the
  base query already restricts to applied reports, `mofapplied = 0` now returns
  an empty list instead of the error reports.
  - **Impact:** clients (including the Terraform provider) that relied on the
    default returning failed reports must request them through another channel or
    account for the new default.
  - `scan` errors on a nullable `reboot_requested` no longer silently drop the
    report (`X-Debug-OperationType` header count is now correct).

**No other endpoint, field or response shape changed.** The remaining changes
below are internal (SQL), frontend-only, or additive.

## Changes

### Security: command injection in the PowerShell compilation invocation

The server used to pass the configuration names on the command line to the
PowerShell compiler
(`-ConfigurationNamesJson '[{"name":"node-a"}]'`). A user-controlled value — such
as a configuration or node name containing shell metacharacters — could therefore
reach a shell `argv`, a command-injection vector reported by SAST.

`internal/service/configuration_repo.go` now writes the node context
(`configuration_names`, `node_name`, `tags`, `certificate_der`, `nodes`) to a
temporary JSON file and invokes the compiler with only the server-generated,
immutable path: `-NodeContextPath <path>`. No user-controlled value reaches the
command line anymore.

The shipped reference compiler
(`powershell/DSCConfigurationRepo/scripts/Compile-Configurations.ps1`) already
declares `-NodeContextPath` and reads `$nodeContext.configuration_names`, so it
keeps working unmodified. A **custom compiler script that only declares
`-ConfigurationNamesJson` must be updated** to read `-NodeContextPath` (or to
decode the JSON `configuration_names` itself), otherwise PowerShell fails to bind
the missing parameter.

### Security: CSRF on cookie-authenticated state changes

State-changing requests authenticated by a session cookie now require a same-host
`Origin`/`Referer` check. Requests carrying a bearer token (API clients) are
exempt. This closes cross-site request forgery against the admin console.

### Security: DOM XSS in the notification tray

`web/notifications.js` now escapes every value concatenated into an `innerHTML`
sink (errors, security events, node count, ids, occurrences), preventing DOM-based
cross-site scripting in the notifications tray.

### Drift detection: `StateChanged = true` is a drift

A node whose `StateChanged` is `true` is now treated as in drift, and is resolved
only once it is both compliant **and** stable. The `drift_state.last_flip` update
is kept dialect-neutral on Microsoft SQL Server so the drift detection behaves
identically on SQLite and SQL Server.

### Reports list: only applied reports, noise filtered

As described in **API changes**, the reports list is restricted to
`mof_applied = 1`, and the routine/generic-error noise is filtered so the list
stays readable. A `NULL` in the nullable `reboot_requested` column no longer drops
a report; it is logged and skipped instead.

### UI: empty state/status shown as `No state` / `No status`

The node list and node page display an empty state/status as `No state` /
`No status` instead of `Unknown`.

### Observability: dedicated error log

A dedicated `dsc-pull-server-error.log` is always written (independent of
`disable_category_logs`), rotated, and mirrors the standard error log.

### Observability: audited ephemeral re-registration

Ephemeral re-registration (`mode=allow`) is now audited
(`agent.reregistration`), so a freely re-registering ephemeral node remains
traceable. No security notification is raised on a successful re-registration.

### Dependencies and toolchain

- `golang.org/x/crypto` v0.59.0 → v0.60.0
- `golang.org/x/sys` v0.50.0 → v0.51.0
- `golang.org/x/net` v0.63.0 → v0.64.0 (fixes GO-2026-7052, GO-2026-7051)
- Go toolchain / `go` directive `1.26.11` → `1.26.12` in `go.mod`, `ci.yml` and
  `release.yml` (fixes GO-2026-7049, GO-2026-7039, GO-2026-7037 in the standard
  library)
- `softprops/action-gh-release` v2 → v3.0.5
- GitHub Actions pinned to their exact commit (checkout, setup-go,
  upload-artifact, download-artifact) instead of a floating `@v7`/`@v8`
  reference, to avoid a re-pointed tag.

### Version markers

Version markers are raised to the `1.15.1` line (`build/version.json`, and
`dsc_infra_info.db_version` in both schema files and the new migration). The CI
now fails when the release version markers drift apart (app version, stored
database version and release note), and the release workflow refuses a tag that
does not match `build/version.json`. This lets an operator verify, after
deploying the binary and its migration, that the schema upgrade landed
(`db_version` == the release version).

## Impacted files

- `handlers/agent_reports_list.go`, `handlers/agent_reports_list_test.go`
- `handlers/reregistration_policy.go`, `handlers/reregistration_policy_test.go`
- `handlers/register.go`
- `internal/auth/auth.go`, `internal/auth/csrf.go` (new), `internal/auth/csrf_test.go`
- `internal/db/drift.go`, `internal/db/drift_test.go`, `internal/db/mssql_integration_test.go`
- `internal/logs/logfile.go`, `internal/logs/logfile_test.go`
- `internal/service/configuration_repo.go`, `internal/service/configuration_repo_names_test.go`
- `web/notifications.js`, `web/node.js`, `web/nodes.js`
- `main.go`
- `build/version.json`
- `db/schema_sqlite.sql`, `db/schema_mssql.sql`, `db/migration_v1.15.1.sql` (new)
- `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `.github/workflows/docs.yml`
- `rulesets/README.md`, `rulesets/main_branch.json`, `rulesets/release_tags.json` (new)
- `doc/Configuration.md`, `doc/logging.md`, `doc/release_v1.15.1.md`
- `go.mod`, `go.sum`
