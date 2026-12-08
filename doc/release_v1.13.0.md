# Release v1.13.0

Date: 2026-12-08

This release fixes a stored cross-site scripting (XSS) vulnerability in the
administrator audit page: an unauthenticated failed-login request could store
attacker-controlled markup in an audit record, and the audit table rendered the
affected fields without HTML escaping, so the payload would execute in the
application's origin when an administrator opened the page.

## API changes

- **Admin-only endpoints now return `403 Forbidden` instead of `401 Unauthorized`**
  for an authenticated, non-admin caller. `adminOnly` runs after authentication,
  so a refusal means "authenticated but not an administrator"; returning 401 made
  the web client treat a denied action as an expired session and force-redirect to
  `/web/login`, logging the user out. These endpoints now return 403:
  `/api/v1/agents/preenroll`, the bulk agent operations, tag/recompile/certificate
  operations, the scheduler run endpoints, `saml/config`, `dsc/settings`, `audit`,
  `notifications`, `users`, `configuration_models/{id}/revert`, and related admin
  routes. Unauthenticated callers still receive 401.
- **The Go module path was renamed** (see below); external consumers must update
  their import path from `go-dsc-pull/...` to
  `github.com/openinfraops/powershell-dsc-pullserver/...`.
- The `/api/v1/audit` endpoint still returns the stored audit values unchanged;
  the stored-XSS fix is applied at rendering time in the admin audit table (the
  cells are now HTML-escaped text), so no endpoint, field or response shape
  changed.
- **New endpoint** `POST /api/v1/agents/{id}/purge` (admin-only): permanently
  deletes a single node that is already in the trash, bypassing the configured
  agent-purge retention period. It returns `404` if the node is not in the trash
  (an active node must first be soft-deleted) and audits a distinct `purge`
  action.
- **`PUT /api/v1/settings/scheduler` (and the configuration-repo settings) now
  reject a non-HTTPS repository URL.** When configuration-repo synchronization or
  compile-on-node-registration is enabled, saving an `http://` (or any
  non-`https://`) repository URL returns `400 Bad Request` with an explanatory
  error. This is a behavioral change: a previously accepted HTTP repository can
  no longer be saved, and a legacy HTTP repository is logged and refused at
  startup.

## Changes

### Release build: pin the Windows version-info tool (supply-chain guard)

The Windows release script installed `github.com/josephspurrier/goversioninfo/cmd/goversioninfo@latest` at release time and immediately executed it to generate the Windows resource file. `@latest` is not constrained by the repository's `go.mod`/`go.sum`, so a compromised or maliciously published upstream version would run with the release job's permissions and could alter the Windows artifact before it is archived and uploaded.

Fixes:
- `goversioninfo` is now **pinned to `v1.7.0`** and managed through the repository's module graph via a new `tools.go` (build tag `tools`), so its exact version and checksums are recorded in `go.mod`/`go.sum` and verified by Go at install time.
- The build script now runs `go install github.com/josephspurrier/goversioninfo/cmd/goversioninfo` (the pinned version resolved through the module metadata) instead of `@latest`.
- **Build-only checkouts** (`guard`, `build-windows`, `zip-powershell`, `mssql-test`) now use `persist-credentials: false`, so a compromised build step cannot read the persisted workflow token. Only the `release` job (the only job that needs it) retains credentials.

### Configuration-repository sync: enforce HTTPS (credential + code-injection guard)

The scheduler API and the central synchronization validation only required
non-empty repository fields, so an `http://` repository URL was accepted. Because
the configured HTTP BasicAuth credentials were passed unchanged to `go-git` for
clone/fetch/pull and the transport had no TLS, an on-path attacker could capture
the repository credential and substitute the fetched branch with a
self-consistent descendant containing an attacker-controlled compiler. The
relative compiler path is resolved inside the fetched checkout and executed with
PowerShell `ExecutionPolicy Bypass` under the pull-server service account, so a
substituted checkout is equivalent to arbitrary code execution.

Fixes:
- New `ValidateConfigurationRepoURL` at the central sync boundary parses the URL
  and rejects anything that is not a plain `https://` URL (with a host), so no
  Git operation ever runs against an HTTP or unsupported transport.
- The `PUT` settings handler validates the repository URL at save time, so an
  insecure HTTP repository can never be persisted.
- Legacy-imported settings (from config file) are validated too: a non-HTTPS
  legacy repository URL is logged and refused at startup instead of being
  synchronized.

### Force-purge a trashed node, bypassing the retention period

The trash permanently deletes nodes only once they have been in the trash for the
configured agent-purge retention period; an operator who wanted to remove a
trashed node immediately had to wait (or empty the whole trash). A per-node
"Purge now" now permanently deletes a single trashed node immediately. The trash
remains the mandatory path: an active node cannot be purged in one click — it
must first be soft-deleted, then purged.

### CI: stop releasing from an attacker-controlled tag (PowerShell injection)

The release workflow pushed on any `v*` tag and the Windows build job embedded
`${{ github.ref_name }}` directly inside a double-quoted PowerShell string
(`$tagVersion = "${{ github.ref_name }}"...`). Git ref names may contain
characters such as `"`, `;` and `#`, so a tag like
`v";Set-Content injected.txt x;#` turned the intended string assignment into
attacker-selected PowerShell. Because the ancestry guard only validated the
tagged commit (not the tag name), a malicious tag pointing at an existing commit
on `main` could still reach the build job, and the workflow's `contents: write`
let the injected code mutate repository contents or release metadata.

Fixes:
- The tag name now reaches the release jobs **via an environment variable**
  (`RELEASE_TAG`), never interpolated into PowerShell source.
- The tag is **validated against the strict shape** `^v[0-9]+\.[0-9]+\.[0-9]+$`
  both in the `guard` job (so a bad tag fails before any build) and in the build
  step (defense in depth). A non-version tag is rejected.
- `contents: write` is **scoped to the `release` job only** (plus `actions: read`
  for artifact download) instead of the whole workflow, so the jobs running the
  attacker-influenced tag can no longer mutate repository contents.

### Add-node action hidden from non-admins (no forced logout on deny)

The "Add node" (pre-enrollment) button is only meaningful for administrators: the
pre-enroll API is admin-only, so a non-admin who clicked it was denied by the API
and, because the route-level `adminOnly` middleware returned `401 Unauthorized`,
the web client treated the refusal as an expired session and force-redirected to
`/web/login` — abruptly logging the user out.

The `#preenroll-btn` button is now hidden for users without the admin role (on the
`userReady` event, the point at which `user_session.js` has populated
`window.currentUser`), and `adminOnly` returns `403 Forbidden` instead of `401`
for authenticated non-admin callers, so a denied admin action no longer logs the
user out.

### DOM XSS: safely render the release tag in the About modal

The authenticated About modal injected the latest upstream GitHub release tag
and URL into an HTML string via `latest.innerHTML`, so a release tag containing
markup (for example `<svg/onload=alert(1)>`) would execute script in the
application origin when an authenticated user opened About. The tag and URL
come from the configured release repository and are therefore untrusted.

The release link and badge are now built with the DOM API
(`createElement` + `textContent`) instead of `innerHTML`, so the tag is rendered
as text and the URL is set as an `href` property (never parsed as HTML). The
upstream values are also sanitized server-side before they are returned and
persisted: tags carrying HTML-/attribute-sensitive characters are dropped, and
only a genuine `http(s)` URL is accepted (a `javascript:`/`data:` link or one
with attribute-breaking/whitespace characters is rejected). An invalid value
leaves the fields empty, which the client renders as plain text.

### Go module path renamed

The Go module path is now `github.com/openinfraops/powershell-dsc-pullserver`
(previously `go-dsc-pull`). The old path has no dot in its first element, so it
is a valid local module path but cannot be fetched from the Go module proxy and
is not indexed by the Go ecosystem. The new path is the repo's canonical GitHub
path, so the module is resolvable and ecosystem-recognized. All internal imports
were updated, and the build's `-ldflags -X` package paths were adjusted so
`Version`/`Commit`/`BuildDate` are still injected. This changes the import path
for any external consumer.

This also improves how the project is referenced across the Go ecosystem: a
domain-qualified module path lets the Go module proxy, `govulncheck`/OSV and the
vulnerability databases (including GitHub Security Advisories and published
CVEs) correctly associate security advisories and package metadata with this
module, instead of leaving them unindexed under a non-fetchable local path.

The binary name and artifact are unchanged (`DSC-Admin-Console.exe` /
`DSC-Admin-Console.zip`); product branding (registry/data folder names,
`companyName`, LICENSE, CONTRIBUTING) and the runtime User-Agent are untouched.

### Stored XSS: escape audit-table cells

The login handler's "no such user" branch records the request-controlled
username in both the audit user-email field and the failure details. The
`/web/admin/audit` DataTables table rendered `UserEmail`, `Target` and `Details`
with no cell renderer, so DataTables' default HTML-capable string-cell writer
assigned the value directly to the cell markup. An unauthenticated attacker
needs only one failed-login request (rate-limiter permitting) to poison the
stored record; it executes when an administrator later visits the protected
audit page.

The admin audit table now renders every text column through a page-local `esc`
helper (the same pattern already used for the node-name/report stored-XSS fix),
so the cells are HTML-escaped text and markup can no longer be interpreted.
All columns are escaped for defense in depth; the attacker-controllable free-text
columns are `UserEmail`, `Target` and `Details`.

## Impacted files

- `.github/workflows/release.yml`
- `scripts/build-windows.ps1`
- `tools.go`
- `go.mod`
- `go.sum`
- `internal/service/configuration_repo.go`
- `internal/service/configuration_repo_git_test.go`
- `handlers/scheduler_config_api.go`
- `handlers/agent_api.go`
- `internal/db/agent_trash.go`
- `internal/db/agent_trash_test.go`
- `main.go`
- `web/nodes.js`
- `web/node.js`
- `internal/routes/web_routes.go`
- `web/user_session.js`
- `internal/service/release_check.go`
- `internal/service/release_check_test.go`
- `web/admin_audit.js`
- `doc/release_v1.13.0.md`
