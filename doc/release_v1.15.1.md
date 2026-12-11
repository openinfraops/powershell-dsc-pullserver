# Release v1.15.1

Date: 2026-12-11

This is a hardening and stability patch. It closes the remaining SAST findings
(command injection, CSRF), hardens the drift detection and the reports listing,
improves observability (dedicated error log, audited ephemeral re-registration),
and updates the Go and GitHub Actions dependencies.

## Security

- **Command injection** — the PowerShell invocation no longer passes the
  configuration names on the command line; they travel through the `-NodeContextPath`
  JSON file instead. No user-controlled value reaches a shell `argv` anymore.
- **CSRF** — state-changing requests authenticated by cookie now require a
  same-host `Origin`/`Referer` check (API/bearer requests are exempt).
- **DOM XSS** — `web/notifications.js` now escapes every value concatenated into
  an `innerHTML` sink (errors, security events, node count, ids, occurrences).

## Drift & reporting

- **Drift detection** — `StateChanged = true` is now treated as a drift, and a
  node is resolved only once it is both compliant and stable. The
  `drift_state.last_flip` update is kept dialect-neutral on SQL Server.
- **Reports list** — only reports with `mof_applied = 1` are shown, and the
  routine/generic-error noise is filtered out so the list stays readable.
  `GET /reports` now filters on `mof_applied`.
- **Node page** — an empty state/status is displayed as `No state` / `No status`
  instead of `Unknown`.

## Observability

- A dedicated **`dsc-pull-server-error.log`** is always written (independent of
  `disable_category_logs`), rotated, and mirrors the standard error log.
- **Ephemeral re-registration** (`mode=allow`) is now audited too
  (`agent.reregistration`), so a freely re-registering ephemeral node remains
  traceable. No security notification is raised on a successful re-registration.

## Dependencies

- `golang.org/x/crypto` v0.59.0 → v0.60.0
- `golang.org/x/sys` v0.50.0 → v0.51.0
- `softprops/action-gh-release` v2 → v3.0.5 (pinned to the tag commit)

## Version markers

Version markers are raised to the `1.15.1` line (`build/version.json`, and
`dsc_infra_info.db_version` in both schema files and the new migration). The CI
now fails when the release version markers drift apart (app version, stored
database version and release note), and the release workflow refuses a tag that
does not match `build/version.json`. This lets an operator verify, after
deploying the binary and its migration, that the schema upgrade landed
(`db_version` == the release version).

## Impacted files

- `handlers/reregistration_policy.go`
- `handlers/register.go`
- `internal/auth/csrf.go` (new), `internal/auth/auth.go`
- `internal/db/drift.go`
- `internal/logs/logfile.go`
- `internal/service/configuration_repo.go`
- `web/notifications.js`
- `build/version.json`
- `db/schema_sqlite.sql`, `db/schema_mssql.sql`
- `db/migration_v1.15.1.sql` (new)
- `.github/workflows/ci.yml`, `.github/workflows/release.yml`
- `go.mod`, `go.sum`
