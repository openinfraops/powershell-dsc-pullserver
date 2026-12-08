# Release v1.13.0

Date: 2026-12-08

This release fixes a stored cross-site scripting (XSS) vulnerability in the
administrator audit page: an unauthenticated failed-login request could store
attacker-controlled markup in an audit record, and the audit table rendered the
affected fields without HTML escaping, so the payload would execute in the
application's origin when an administrator opened the page.

## API changes

**No API changes.** The `/api/v1/audit` endpoint still returns the stored audit
values unchanged; the fix is applied at rendering time in the admin audit table
(the cells are now HTML-escaped text), so no endpoint, field or response shape
changed.

## Changes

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

- `web/user_session.js`
- `internal/service/release_check.go`
- `internal/service/release_check_test.go`
- `web/admin_audit.js`
- `go.mod`
- `scripts/build-windows.ps1`
- `doc/release_v1.13.0.md`
