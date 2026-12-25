# Release v1.12.0

Date: 2026-12-07

This release is a focused security and hardening pass. It fixes a series of
security issues (SAML account hijacking, an API-token CPU-exhaustion DoS,
stored XSS in DSC reports, unauthorized agent-config link mutation, client-cert
validation being off by default, report claiming, the Git repository password
leaking from the scheduler API, spreadsheet formula injection in CSV exports,
and an unencrypted/unvalidated SQL Server connection), rejects tokens of
deactivated users, bumps a set of dependencies (including a migration to the
maintained `microsoft/go-mssqldb`), and makes the SQL schema tolerate
pre-existing databases. The CI now validates the DB migration against a real
SQL Server before a release.

## API changes

**All changes are behavioral hardening — no endpoint path was removed, and no
field was renamed.** External integrations should note the following:

- *Behavioral (breaking):* `GET /api/v1/scheduler/config` — the
  `configuration_repo_password` field now returns the masked placeholder
  `********` instead of the plaintext repository password. `PUT
  /api/v1/scheduler/config` treats an empty value or that same placeholder as
  "keep the already-stored password". Clients must never read the actual secret
  back from the API; submit a real value only to change it.
- *Additive:* `GET /api/v1/agents/export`, `GET /api/v1/agents/{id}/reports/export`
  and `GET /api/v1/audit/export` — CSV cells that could be interpreted as a
  spreadsheet formula (leading `=`, `+`, `-`, `@`) are now prefixed so the cells
  are rendered as text, neutralizing formula injection. Human-readable values
  are unchanged.
- *Behavioral:* JSON Web Tokens and API tokens belonging to a **deactivated**
  user are now rejected (login and every authenticated request), instead of
  remaining valid until expiry.
- *Behavioral:* `POST`/`DELETE` on the agent-configurations link now require the
  **admin** role (previously any authenticated user).

## Changes

### SAML: never hijack a local account

The SAML login flow previously validated only the SAML assertion payload and
could sign in a user even when the email matched a **local** account that was
not associated with the configured SAML identity provider. A malicious or
misconfigured assertion could therefore take over a local account. SAML sign-in
now matches only accounts whose `source` is the SAML Identity Provider
(`saml`); local accounts are never logged in through the SAML flow.

### API token verification: O(1) indexed lookup (CPU exhaustion)

`CheckAPIToken` previously iterated over every active token and ran a bcrypt
comparison per token on each unauthenticated request, allowing an attacker to
exhaust CPU in proportion to the number of active tokens. Tokens are now stored
with a `token_sha256` digest and verified via a single indexed lookup; legacy
tokens are lazily backfilled on first successful use. The schema migration adds
the column and the `idx_user_api_tokens_sha256` index for both fresh and
pre-existing databases (see below).

### Stored XSS: escape node name and DSC report fields

User-controlled node names and DSC report fields (`status`, `status_data`,
`reboot_requested`, etc.) are now HTML-escaped where they are rendered, so a
malicious node or report can no longer inject script into the Web UI.

### Agent-configurations link requires admin

`POST`/`DELETE` on the agent-configurations link (attaching a configuration
name to a node) are now restricted to admins, closing an authorization gap that
let any authenticated user modify node configuration links.

### Client-certificate validation defaults to on

When `enable_client_cert_validation` is absent from the DSC server config, it
now defaults to `true` (validating the node certificate). Operators who relied
on the previous insecure default must explicitly set it to `false`.

### Report update scoped to (job_id, agent_id)

The DSC report update path now scopes the write to a single `(job_id,
agent_id)` pair, so a client can no longer "claim" (overwrite) another node's
report by submitting it under a different identity.

### Git repository password no longer returned

The scheduler configuration API never returns the plaintext Git repository
password: `GET /api/v1/scheduler/config` returns a masked placeholder, and the
PUT path preserves the stored value unless a new password is supplied. See the
API section for the exact behavior.

### CSV export formula injection neutralized

Agent, agent-report and audit CSV exports now prefix cells that begin with a
spreadsheet formula marker, so opening the CSV in Excel or LibreOffice cannot
execute a formula sourced from node/report/user data.

### SQL Server connection: encrypted and validated; DSN credentials escaped

The SQL Server connection string is built with encryption on by default
(`encrypt=true`, `trustservercertificate=false`) and the credentials/values are
percent-encoded so special characters cannot break or inject into the DSN.
This closes a data-in-transit and DSN-injection gap for MSSQL deployments.

### Tokens of deactivated users rejected

JSON Web Tokens and API tokens are now checked against the user `is_active`
flag on each authenticated request (and at login). Deactivating a user
immediately invalidates their existing tokens instead of letting them work
until expiry.

### Schema migration: tolerate pre-existing databases

`schema_sqlite.sql` / `schema_mssql.sql` no longer `CREATE INDEX` on
`user_api_tokens(token_sha256)` during `InitDB`. On a database created before
`token_sha256` existed, that statement failed with `no such column:
token_sha256` (SQLite) / `Invalid column name` (SQL Server) and the server
refused to start. The index is now created idempotently by `EnsureAPITokenSchema`
(which runs after the schema) for both fresh and existing databases. The
`token_sha256` column stays in the `CREATE TABLE` for fresh databases.

### Dependencies

- Migrated the Microsoft SQL Server driver `denisenkom/go-mssqldb` (archived) to
  the maintained `microsoft/go-mssqldb v1.12.0`.
- Bumped `go-git` to `v5.19.4`, `golang-jwt` to `v5.4.0`, and
  `modernc.org/sqlite` to `v1.64.0`.

### CI: SQL Server migration gate

The release workflow now runs a `mssql-test` job against a real SQL Server
(hosted runner + SQL Server container, no self-hosted infrastructure) and only
publishes a release if the schema/migration validates on a fresh **and** a
pre-existing database. The migration invariants are also unit-tested without a
database. Additionally, a `guard` job fails the release unless the tag's commit
is an ancestor of `main`, so a release can never be built from a tag that points
at code not merged into the default branch.

## Impacted files

- `handlers/saml_login.go`
- `internal/db/api_token.go`
- `internal/db/api_token_schema_ensure.go`
- `internal/db/api_token_schema_ensure_test.go`
- `internal/db/api_token_test.go`
- `internal/db/user_active.go`
- `internal/db/mssql_integration_test.go`
- `internal/db/db.go`
- `internal/db/db_test.go`
- `internal/db/initdb.go`
- `internal/auth/isadmin.go`
- `internal/appconfig.go`
- `handlers/web_jwt_auth.go`
- `handlers/metrics_api.go`
- `handlers/agent_configs_api_postdelete.go`
- `handlers/sendreport.go`
- `handlers/scheduler_config_api.go`
- `handlers/export_agents_csv.go`
- `handlers/export_reports_csv.go`
- `handlers/export_csv_injection_test.go`
- `handlers/audit_list.go`
- `handlers/user_api.go`
- `db/schema_sqlite.sql`
- `db/schema_mssql.sql`
- `db/migration_v1.12.0.sql`
- `go.mod`
- `go.sum`
- `.github/workflows/ci.yml`
- `.github/workflows/release.yml`
- `doc/README.md`
- `doc/release_v1.12.0.md`
