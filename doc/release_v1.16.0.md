# Release v1.16.0

Date: 2026-12-13

A hardening and audit release over `v1.15.1`. It closes the remaining SAST
findings (log-line injection in the DSC handlers, environment leakage to the
PowerShell compiler subprocess, secret leakage from the key-generation script,
last unescaped DOM sinks in the admin console), hardens the HTTP surface with
security headers, completes the audit trail for user, SAML and certificate
rotation operations, retires the legacy API-token verification path, hardens
drift detection (per-report resource cap + retention), defaults ephemeral
re-registration to approval for new installs, and maps the full MS-DSCPM
protocol into the repository documentation. It also removes dead code and
enables report auto-cleanup in the shipped example configuration.

## API changes

**Additive:**

- `GET/PUT /api/v1/dsc/settings` — the settings payload now includes the new
  `drift_max_resources_per_report` integer field (cap on the number of resources
  per report before a drift event is truncated; default `1000`, `0`/`null` to
  keep it). `PUT` rejects a non-positive value with `400`.

**Behavior change on an existing setting (affects new installs only):**

- `GET /api/v1/dsc/settings` — the default value of `ephemeral_reregistration_mode`
  is now `approval` (was `allow`) for a **fresh database**. A non-persistent
  (ephemeral) node's re-registration is therefore held in
  `pending_reregistration` until an admin approves it, instead of being silently
  allowed. An **existing** database that already stores a valid value (for
  example `allow`) is unchanged: the default is applied only when the stored
  value is invalid.

**Breaking (legacy API tokens):**

- API tokens are now verified **only** by the indexed SHA-256 digest lookup
  (`token_sha256`). The legacy bcrypt fallback (a per-request scan against
  `token_hash` for rows with a NULL digest) is removed, and the unused bcrypt
  `token_hash` column is **dropped** from the table (see *API tokens* below).
  On startup the server **revokes** any active token that still lacks a digest
  (created before v1.12 and never re-verified); those tokens are rejected and the
  user must re-create them. The `Authorization: Token <token>` contract is
  unchanged — only tokens without a digest are affected.

No other endpoint, field or response shape changed. The remaining changes below
are internal (DB), DSC-protocol-facing, frontend-only, or additive.

## Changes

### Security: HTTP security headers on every response

`X-Content-Type-Options` (`nosniff`), `X-Frame-Options` (`DENY`) and a minimal
`Content-Security-Policy` are now emitted on every response, plus
`Strict-Transport-Security` when the client-facing scheme is HTTPS. A new
`request_secure` helper decides whether the request is secure: a direct TLS
connection (`r.TLS != nil`), or a trusted proxy from `web_ui.trusted_proxies`
that forwarded `X-Forwarded-Proto: https` (TLS terminated at a load balancer /
reverse proxy). `X-Forwarded-Proto` is only trusted from a trusted peer, so an
untrusted client cannot spoof it.

### Web console: vendor the client-side libraries offline

The admin console and the login page used to load their JavaScript and CSS
(jQuery, DataTables, Bootstrap, AdminLTE, Font Awesome, Chart.js) from public
CDNs, so the UI was unusable in an air-gapped or restricted environment and
every page load depended on an external network request. These libraries are
now vendored locally under `web/vendor/` and referenced through `/web/vendor/...`
in `templates/head.tmpl` and `templates/login.tmpl`, each pinned to an exact
version (jQuery 3.6.0, DataTables 1.13.7, Bootstrap 4.6.2, AdminLTE 3.2, Font
Awesome 5.15.4, Chart.js 4.6.3). Because everything is now served from the same
origin, the Content-Security-Policy was tightened to drop the previously
whitelisted CDN origins (`cdn.jsdelivr.net`, `cdn.datatables.net`,
`cdnjs.cloudflare.com`, `code.jquery.com`) and rely on `'self'` only. The small
inline `<script>` blocks that remained in a few templates (`login.tmpl`,
`saml_jwt.tmpl`, `configuration_model.tmpl`, `users.tmpl`, `user_edit.tmpl`) were
moved to external `web/*.js` files, which lets `script-src` drop `'unsafe-inline'`
and stay `'self'` only — inline script injection is now blocked outright.
`style-src` keeps `'unsafe-inline'` while the templates and JavaScript use inline
`style` attributes. The webfont MIME types (`woff`/`woff2`/`ttf`/`eot`) are
registered so the locally served
Font Awesome icons load with the correct content type, and the vendored font
files are marked binary (`-text`) in `.gitattributes` so `autocrlf` never
corrupts them. A `web/vendor/README.md` records each dependency, its version and
licence. The `web/vendor/` tree is packaged into the release zip through the
existing `xcopy web release\web /E /I` step.

The vendored libraries are now served from the app's own origin instead of a CDN
(which sent long-lived `Cache-Control` headers). The `/web/` static handler used
to re-validate every asset on each page navigation, forcing the browser to
re-check ~1.4 MB of AdminLTE CSS on every visit. It now sends
`public, max-age=2592000, must-revalidate` for assets under `/web/vendor/`
(pinned to a fixed version, they change only between releases) while keeping
`no-cache, must-revalidate` for the app's own release-derived assets
(`web/*.js`, `style.css`, `favicon.svg`, `fr-FR.json`), so page transitions stay
fast without risking stale app code after a deployment.

Because the vendored libraries are large (the AdminLTE CSS is ~1.4 MB), the Web
UI/API handler is now wrapped in a gzip middleware: when the client advertises
`Accept-Encoding: gzip`, compressible responses (`text/*`, `application/json`,
`application/javascript`, `image/svg+xml`, …) are transferred compressed, which
cuts the first page load dramatically. The middleware respects the edge cases —
it never double-compresses an already-encoded response, never rewrites a
bodyless status (`204`/`304`), a `HEAD` request or a `Range` request (so
byte-range semantics stay intact), and it leaves non-compressible media types
(images, fonts, zips, rich media) untouched. A `Vary: Accept-Encoding` header is
added so caches key on the negotiated encoding. The DSC protocol handler is
deliberately left uncompressed: it serves binary module downloads to a
machine-to-machine client.

The AdminLTE content background (`#f4f6f9`) is now set inline through
`html, body` in the shared `templates/head.tmpl`: the `<body>` default is white,
and the light grey only came from `.content-wrapper` once the large AdminLTE
stylesheet was applied, so navigating between pages flashed white. Painting the
background in the `<head>` (after the `<link>` styles, so it is not overridden
by the Bootstrap reset's `body { background: #fff }`) removes the flash, matching
what `login.tmpl` already did for the login page.

### Web console: content-hash static assets for immutable caching

The `/web/` static handler re-validated the app's own JS/CSS on every page
navigation (`no-cache, must-revalidate`) to avoid serving a stale asset after a
deployment. That guarantees correctness but adds a re-validation round trip per
asset on each navigation. A new `internal/staticassets` package computes a
content hash (SHA-256) per file under `web/` at startup and exposes an `{{asset}}`
template function that appends `?v=<hash>` to asset URLs; all asset references in
the templates (`head.tmpl`, `menu.tmpl`, `layout.tmpl` and the page templates)
now go through it. Because the URL changes whenever the content changes, a
content-hashed asset is served immutable (`public, max-age=31536000, immutable`):
the browser caches it forever and a new release simply references new URLs, so
there is no re-validation on navigation and no stale asset. The standalone
`login.tmpl` and `saml_jwt.tmpl` pages are served as plain files (not through the
template engine), so they keep un-versioned URLs.

The content-hash index is built with a symlink-safe walk: `internal/staticassets`
opens `web/` as an `os.Root` and reads every file relative to it, so a path
handed to the walk callback can never escape `web/` through a swapped symlink.
This removes the time-of-check/time-of-use race behind a symlink swap (gosec
G122, former `filepath.Walk` + `os.ReadFile`). The two gosec G203 findings
(Cross-site Scripting, MEDIUM) on `{{asset}}` are false positives and are
annotated `#nosec G203`: the asset path is always a hard-coded literal in a
`.tmpl` and the version is a SHA-256 hex prefix, so neither is
attacker-controlled.

### Web console: sidebar menu highlights the right item on first paint

The AdminLTE sidebar previously hard-coded `class="nav-link active"` on the
Dashboard link in `templates/menu.tmpl`, and a client script
(`web/user_session.js`) re-derived the correct item from the URL after
`DOMContentLoaded`. Because the page was painted with the hard-coded class
before the script ran, navigating between menu pages briefly highlighted
Dashboard (a ~half-second flash) before the script corrected it.

The active item is now rendered server-side: a single
`handlers.ActiveMenuForPath` function maps a request path to the sidebar menu
key, every layout handler derives its `ActiveMenu` from `r.URL.Path` through it,
and `menu.tmpl` turns it into the `active` class (and `menu-open` on the
Administration parent when a child is active). The correct item is highlighted
before the first paint, and the client-side re-derivation was removed so there
is nothing to correct after load. Profile, 404 and access-denied pages have no
menu item highlighted, as expected.

The layout rendering itself is also collapsed into a single
`handlers.RenderPage(w, r, pageTmpl, title)` helper, which parses the shared
layout (layout + head + menu + footer) plus the page template, injects
`ActiveMenu` from the request path and executes it. Every page handler is now a
one-line call instead of ~20 lines of `template.New(...).ParseFiles(...)`
boilerplate, the error handling is centralised, and a page can no longer forget
to pass the active menu. The 404 page writes its status then renders through the
same helper; the access-denied page (which the admin-only middleware renders
after writing 403) uses `RenderPageWithMenu` with an explicit empty active menu,
so the sidebar highlights no item and does not reveal which admin route the user
attempted to reach.

The parsed templates are cached per page (`handlers/templateCache`) so the
shared layout and each page template are parsed once and re-used on every
request, instead of re-reading and re-parsing the files from disk on each page
load. This is safe for concurrent requests (a parsed template is safe for
concurrent execution) and is consistent with the content-hash of the static
assets, which are also indexed once at startup: editing a `.tmpl` (or an asset)
now requires a server restart, which is the normal deployment flow.

### Security: log-line injection in the DSC handlers

The request-derived identifiers were written to the standard logger with `%s`,
so an attacker-controlled CR/LF became a real physical line break (log-line
injection). Both are now sanitized with `logs.SanitizeLogMessage` before
formatting:

- `GetReportsHandler` — the URL-derived `AgentId`/`JobId` (the initial line and
  the not-found line).
- `GetDscActionNodeHandlerWithId` — the request-body `ConfigurationName` and
  `Checksum` (lookup, not-found, hash-reporting and last-usage lines).

### Security: the PowerShell compiler subprocess no longer inherits the server env

The configuration compiler is launched with an explicit allowlist of the runtime
variables the PowerShell host needs (`SystemRoot`, `windir`, `PATH`, `TEMP`,
`PSModulePath`, locale, …) plus the DSC secret thumbprint. Application secrets
such as `JWT_SECRET`, the database connection string and repository credentials
are no longer passed to the subprocess, which previously inherited the parent
environment.

### Security: the key-generation script no longer leaks secrets to host output

`Generate-SecureKeys.ps1` used to write the JWT shared secret and DSC
registration key to host output unconditionally, so they landed in transcripts,
CI logs and session recorders even when `-OutputFile` requested a restricted
file. Secret-bearing host output now requires an explicit `-PrintSecrets`
opt-in, and `-OutputFile` never prints the secret-bearing report to the host.

### Security: escape the last unescaped stored text in the admin console

The DOM sinks that print stored text in the web console are now escaped
(`configuration_model.js`, `modules.js`, `profile.js`, `node.js`, `nodes.js`),
closing the remaining DOM-based cross-site scripting in the admin tables. The
orphaned `web/app.js` and `web/admin.js` are removed: they built an agents
table with unescaped columns and inline `onclick('...')` string injection but no
template loads them, so they were dead code that would reintroduce the same XSS
class if ever wired up. The Go templates already use `html/template`
(contextual auto-escaping).

### Audit: user create/update now write audit events

`POST /api/v1/users` and `PUT /api/v1/users/{id}` committed account changes
without an audit event. After a successful INSERT/UPDATE, an `internaldb.InsertAudit`
row is written (`action` `create`/`update`, `target` `user`) with the
authenticated actor, non-secret details and the source IP. The plaintext
password and its bcrypt hash are never logged.

### Audit: SAML auto-provisioned users and role changes

- A user auto-provisioned through the SAML login handler (`CreateSamlUser`) now
  writes a `create`/`user` audit event attributed to the federated user's own
  e-mail.
- The every-login SAML profile refresh is audited **only when the role actually
  changes** (`update`/`user`), so a role change is recorded without flooding the
  audit table on every login.

### SAML: fully parameterised SQL (no string-built statements)

The SAML federation queries in `internal/db/saml_federation.go`
(`CreateSamlUser`, `UpdateSamlUserProfile`, `BindSamlUserFederation`,
`RebindUnstableSamlUser`) built part of their SQL by string concatenation: the
transient/entity formats were inlined as `'...'` literals and the timestamp used
a DB-specific `NowExpr(driver)` expression. A SAST scan reported this as a
potential SQL injection.

All four statements are now fully parameterised — every value, including the
transient/entity formats and `last_logon_date`, is bound as a `?` parameter, so
no dynamic fragment is interpolated into the SQL. The timestamp is computed in
Go as UTC (`time.Now().UTC()`), consistent with the rest of the system (the web
console parses timestamps as UTC); this also removes the MSSQL/other driver
split and the now-unused `driver` argument from these internal functions. The
other `+NowExpr(driver)` call sites are unchanged: that expression is a fixed,
driver-whitelisted literal, not user input.

### Web console: removed the dead `auth_check.js` client script

The legacy `web/auth_check.js` checked for a `jwt_token` in `localStorage` and
redirected to `/web/login` when absent. The session moved to a `jwt_token`
cookie enforced by the `WebJWTAuthMiddleware` (which redirects to `/web/login`
server-side), so the script became a no-op and was emptied. The four templates
that still referenced it (`layout.tmpl`, `index.tmpl`, `nodes.tmpl`,
`configuration_model.tmpl`) no longer load it, and the empty file is removed —
no client-side auth check is lost, the redirect is handled by the middleware.

### Audit + security: node-initiated certificate rotation

A node-initiated `CertificateRotation` is now audited
(`agent.certificate_rotation`, with before/after thumbprint and source IP) and
is **refused** (`403`) when client-certificate validation is disabled. The
security of the rotation rests on the node proving it holds the current
certificate; with mTLS off that proof is skipped, so an unsolicited rotation
would be an unauthenticated replacement of a node's certificate.

### Security: retire the legacy API-token verification path

API tokens are verified only by the indexed SHA-256 digest lookup; the legacy
bcrypt scan and the on-use lazy backfill are gone (no per-request O(N) bcrypt
work). Active tokens without a digest are revoked at startup so the cutover is
visible in the Web UI and the user re-creates the token.

### API tokens: drop the dead bcrypt column and warn about legacy tokens

The `token_hash` column (a bcrypt hash) is now **dropped** entirely. Since the
SHA-256 lookup replaced the bcrypt verification path, `token_hash` was never
read — it was only populated to satisfy the column's `NOT NULL` constraint,
wasting a bcrypt hash computation (a deliberately expensive operation) on every
token creation. `StoreAPIToken` no longer computes it, the column is removed
from both schema files, and the migration drops it on an existing database
(`DropLegacyAPITokenHashColumn`, idempotent per driver).

Because a legacy token (one with no `token_sha256` digest) can no longer be
validated, the server now surfaces it to the operator instead of leaving it
silent:

- The **token list** (`web/profile.js`) flags such a token with a `Needs
  renewal` badge (`GET /api/v1/users/{id}/tokens` returns a `legacy` flag; the
  `token_sha256` digest is never exposed).
- On startup, when the migration revokes legacy tokens, a **security
  notification** (`api_token.legacy.invalidated`, severity `high`) is raised so
  it appears in the notification tray. The affected token must be re-created.
  The notification now **identifies each affected token and its owner**: the
  `target` column lists the token label(s), the `actor` column the owning user
  email(s), and `details` enumerates every `'label' owned by <email>` — so the
  operator can tell which token belonged to whom (a missing label or deleted
  user falls back to the token/user id).

### Database: purge error occurrences with the agent in one transaction

The manual agent-purge path deleted the agent and its dependent rows but left
`error_occurrences` orphaned. `error_occurrences` is now deleted inside the same
transaction as the agent purge (`purgeAgentTx`), so both the manual and the
scheduled path remove them atomically: if the occurrence cleanup fails the whole
purge rolls back and the endpoint reports failure instead of success. This stops
an authenticated non-admin from reading a deleted node's occurrence metadata via
the error-group node endpoints.

### Re-registration policy

- **Log-only validation** of a registration's `AgentId`/`NodeName`: a malformed
  `AgentId` (not a well-formed GUID) or an empty/whitespace `NodeName` now emits
  an observational audit entry (`agent.register_validation`) and a log line, but
  the registration is still **accepted**. Strict enforcement is deferred to a
  future release.
- **New installs default ephemeral re-registration to `approval`** (see *API
  changes*); existing databases keep their stored value.
- **Braced GUID forms** (`{...}`) are accepted by the registration validation,
  matching MS-DSCPM §2.2.3.4, alongside the canonical dashed and 32-hex no-dash
  forms.

### Drift detection hardening

- **Per-report resource cap:** a report that exceeds
  `drift_max_resources_per_report` (default `1000`) is truncated with a
  `WARN [DRIFT]`, and the cap is exposed via `GET/PUT /api/v1/dsc/settings` and
  the settings UI.
- **Drift event retention:** `PurgeOldDriftEvents` deletes resolved drift events
  older than the retention window (open/active drift is kept), driven by
  `enable_drift_retention_cleanup` / `drift_retention_days` /
  `drift_retention_interval_mins` and a scheduled task.
- **Upgrade migration:** on an upgrade (`stored db_version` < app version), the
  drift knobs are copied from `config.json` into `dsc_settings` only where the
  DB value is `NULL` (never overriding an existing value; idempotent).

### Configuration

`enable_report_auto_cleanup` is now `true` in the shipped example configuration
(`config_example.json`) so periodic report cleanup is enabled out of the box; the
documented default and local `config.json` are unchanged.

### Release check: correct "update available" decision

The About page decides whether an update is available by comparing the running
build with the latest published release. This used an **equality** check
(`latest != current`) rather than an ordering, so a build that was **newer** than
the newest published tag (e.g. this `1.16.0` build while the newest release is
`v1.15.1`, because `1.16.0` is not published yet) reported "Update available"
incorrectly.

`internal/service/release_check.go` now compares versions by numeric ordering
(`latest` is newer than `current` only when its dotted numeric segments are
strictly greater), ignoring a leading `v`/`V` and any prerelease (`-`) or build
(`+`) metadata, and never treating a non-numeric tag (`dev`, malformed upstream
tag) as newer. The About page and the scheduled release-check task now report
"no update" when the build already matches or exceeds the latest published
release.

### Release check: the About page no longer calls GitHub

`GET /api/v1/about` used to query the GitHub `releases/latest` endpoint (a
blocking call, with a 5 s timeout, that also wrote the result to the database)
on **every** render of the About page. That is now the job of the scheduled
`release_check` task, which already runs periodically and persists its result.

`handlers/about_api.go` now only reads the persisted release-check state and
returns a `release_check_enabled` flag. The About page shows the "Latest
release" value (and the "Update available" badge) only when the `release_check`
task is **enabled**; when it is disabled the block is hidden (rather than
showing a stale "Unavailable" or running a blocking call per render). This also
removes the database write and the `WARN [ABOUT]` log each time the page is
viewed when GitHub is unreachable.

### Documentation

The full Microsoft Desired State Configuration Pull Model Protocol (MS-DSCPM)
is mapped into the repository, one file per operation, with an index, the
transport/headers/URI sections, the v2 operations implemented by the server, the
v1.0/v1.1 legacy operations (not implemented), the JSON schema, product-behavior
notes and per-operation sequence examples — so future checks can rely on a single
accurate source instead of re-reading the spec.

### Cleanup

Remove the unused `LoadDBConfig` function from `internal/db` (dead code) and its
now-unused imports, eliminating the SAST "file read" finding at its source.

## Impacted files

- `main.go`, `main_tasks.go`, `config_example.json`, `scripts/Generate-SecureKeys.ps1`
- `handlers/certificate_rotation.go`, `handlers/sendreport.go`, `handlers/register.go`,
  `handlers/reregistration_policy.go`, `handlers/getreports.go`,
  `handlers/getdscaction_node.go`, `handlers/user_api.go`, `handlers/saml_login.go`,
  `handlers/about_api.go`, `handlers/dsc_settings_api.go`
- `internal/auth/request_secure.go`, `internal/middleware/security_headers.go`,
  `internal/middleware/gzip.go`, `internal/middleware/gzip_test.go` (new),
  `internal/staticassets/staticassets.go`, `internal/staticassets/staticassets_test.go` (new)
- `internal/routes/web_routes.go`, `internal/routes/web_vendor_test.go` (new),
  `internal/db/db.go`, `internal/db/agent_trash.go`, `internal/db/drift.go`,
  `internal/db/api_token.go`, `internal/db/api_token_schema_ensure.go`,
  `internal/db/dsc_settings.go`, `internal/db/dsc_settings_schema_ensure.go`,
  `internal/db/initdb.go`
- `internal/schema/appconfig.go`, `internal/schema/api_token.go`,
  `internal/service/configuration_repo.go`,
  `internal/service/release_check.go`, `internal/service/release_check_test.go`
- `db/schema_sqlite.sql`, `db/schema_mssql.sql`, `db/migration_v1.16.0.sql` (new)
- `web/configuration_model.js`, `web/modules.js`, `web/profile.js`, `web/node.js`,
  `web/nodes.js`, `web/dsc_settings.js`, `web/users.js`, `web/user_edit.js`,
  `web/login.js` (new), `web/saml_jwt.js` (new),
  `web/user_session.js`,
  `web/app.js` (removed), `web/admin.js` (removed),
  `templates/head.tmpl`, `templates/login.tmpl`, `templates/saml_jwt.tmpl`,
  `templates/configuration_model.tmpl`, `templates/users.tmpl`, `templates/user_edit.tmpl`,
  `templates/menu.tmpl`, `templates/profile.tmpl`, `templates/dsc_settings.tmpl`
- `web/vendor/*` (new), `web/vendor/README.md` (new), `.gitattributes` (new)
- Tests: `handlers/*_test.go` (about_api, certificate_rotation, dsc_integration,
  getreports, register_validation, reregistration_policy, sendreport_jobid,
  user_api_apitoken_actor, user_api_token_legacy, saml_login),
  `internal/auth/request_secure_test.go`,
  `internal/middleware/security_headers_test.go`, `internal/db/*_test.go`
  (agent_trash, api_token, api_token_schema_ensure, drift, drift_config,
  dsc_settings), `internal/service/configuration_repo_test.go`
- `handlers/activemenu.go`, `handlers/activemenu_test.go` (new),
  `handlers/render.go` (new), `handlers/web_*.go` (audit, configuration_model,
  configuration_model_detail, dsc_settings, error_groups, index, modules, node,
  nodes, notifications, properties, saml_config, scheduler_config),
  `handlers/profile.go`, `internal/routes/web_handlers.go`,
  `internal/routes/web_routes.go`, `internal/middleware/web_admin_only.go`
- `web/user_session.js`, `templates/menu.tmpl`
- Docs: `ROADMAP.md`, `doc/APIv1.md`, `doc/Audit.md`, `doc/Configuration.md`,
  `doc/DatabaseSchema.md`, `doc/Integrations.md`, `doc/installation.md`,
  `doc/dscpull/*` (configuration, drift, protocol-implementation, registration,
  security, README), `doc/dsc-protocole-spec/*` (new set),
  `doc/release_v1.16.0.md`
