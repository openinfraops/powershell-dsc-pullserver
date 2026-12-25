# Release v1.13.2

Date: 2026-12-09

This release:

- fixes three stored cross-site scripting (XSS) vulnerabilities,
- **hardens the configuration-repository Git credential** so it is no longer
  stored in plaintext in the database,
- **fixes a re-registration policy bypass** that let an empty `NodeName` replace
  an existing node's certificate binding,
- **protects the Windows installation tree** so the service binary and uninstall
  script cannot be replaced by a low-privilege principal,
- **fails closed when the JWT shared secret is guessable** so an administrator
  session cannot be forged,
- **requires SAML IdP metadata over HTTPS** so the IdP signing key cannot be
  substituted via an attacker-downgradable transport,
- **binds SAML accounts to an immutable federated identity** (IdP issuer +
  Subject/NameID) instead of the mutable e-mail, so a different principal cannot
  reuse a former principal's account, and
- **revokes the live SAML authentication path immediately** when SAML is disabled
  or its IdP trust is rotated at runtime, instead of leaving the startup-created
  middleware and routes active until a restart,
- **hardens the release workflow** so an unmerged tag cannot run CI test code with
  a repository secret,
- **closes a trusted-proxy login rate-limit bypass** (spoofed `X-Forwarded-For`
  prefix via an append-style proxy) by resolving the client from the proxy chain
  right-to-left,
- **revokes node interaction for soft-deleted agents** so a trashed node can no
  longer submit reports or pull configuration, and raises a security notification
  when a soft-deleted agent still attempts to communicate,
- **restricts the node CSV export to administrators** so an authenticated non-admin
  can no longer download the active or soft-deleted node inventory,
- **fixes audit attribution for administrator actions made with an API token** so
  the actor is resolved to the token owner's identity instead of `?`,
- **closes a login account-enumeration oracle** so the unauthenticated login
  endpoint no longer reveals whether an account is active or SAML-backed, and
- **fixes the node Status badge** so a node whose last DSC report failed no
  longer turns back to OK in the Nodes page because of a later configuration
  checksum check,
- **adds configuration drift detection** so a resource that deviates from its
  last desired state (or oscillates repeatedly) while the node's configuration
  checksum is unchanged is flagged and alerted,
- **fixes a startup crash on an existing database** where the SAML federation
  index was created unconditionally in the base schema (`MSSQL 1913` / SQLite
  "no such column": `CREATE TABLE IF NOT EXISTS users` is a no-op, so the
  `saml_issuer`/`saml_subject` columns were absent) — the index is now created
  idempotently by `EnsureSAMLUsersSchema` after the columns exist,
- **adds error-group archiving**: an operator can archive a resolved error group,
  an archived group that reappears is unarchived and re-opened, and resolved
  groups idle for a configured number of days are auto-archived,
- **surfaces drift detection in the scheduled-tasks UI** with its effective
  enabled state and next run resolved from the database, and a Configure modal,
- **fixes SAML login when the IdP issues a transient/entity NameID** (a new
  opaque value on every login, e.g. Azure AD) by binding the account to a
  stable claim (`user_mapping.subject`) and re-binding previously
  transient-bound accounts, and
- **upgrades a transitive dependency** (`github.com/ProtonMail/go-crypto`) to
  fix an improper-input-validation denial of service.

The three stored-XSS fixes are:

- In the administrator **Users page**: when SAML provisioning is enabled and the
  identity provider lets an ordinary user control a mapped name or email claim,
  the claim is stored in the user profile and later rendered by the Users table
  without HTML escaping. An administrator opening `/web/users` could execute
  attacker-controlled script in the application origin.
- In the **node detail page**: an administrator can store an arbitrary agent tag
  (key/value) that is later interpolated into HTML and inserted with
  `jQuery.html()` without escaping, so the script executes when another
  authenticated user views the affected node.
- In the **custom properties page**: an administrator can store a property
  name/description that is later interpolated into HTML and inserted with
  `$('#propertiesTable tbody').html(...)` without escaping, so the script executes
  when any authenticated user opens the properties page.

## ⚠️ REQUIRED ACTION before upgrading

> **Generate a strong JWT shared secret. If your current `web_ui.shared_secret`
> (or `dsc_pullserver.shared_secret`) is a placeholder, shorter than 32
> characters, or has low character diversity, this version refuses to start
> (fail-closed).** An attacker who guesses the JWT signing key can forge a token
> for an active administrator and pass the JWT + admin authorization checks, so a
> weak key is no longer merely warned about.
>
> ```sh
> .\scripts\Generate-SecureKeys.ps1
> ```
>
> Put a strong random value in `web_ui.shared_secret` (or set the `JWT_SECRET`
> environment variable — a strong override is validated too). A value of 32+ random
> characters from the generator is sufficient. The same effective key is used by
> every JWT signing/verification path.

> **If you use the Git-backed configuration repository (Scheduler) and have set a
> repository password/token, generate the credential-encryption key and add it to
> `config.json` before starting this version, otherwise the server refuses to
> start.**
>
> ```sh
> .\scripts\Generate-CredentialEncryptionKey.ps1
> ```
>
> This sets `dsc_pullserver.credential_encryption_key` in `config.json` (the
> script **refuses to overwrite** an existing key). On first start after this
> upgrade the server **automatically converts** the existing plaintext credential
> in the database to ciphertext. **If that key is missing while a repository
> credential is configured, the server fails to start** (fail-closed).
>
> - If you **do not** use the configuration repository, no key is required.
> - The Git password/token is now encrypted at rest with AES-256-GCM; the
>   database, backups, exports and diagnostics only ever contain ciphertext.
> - To **rotate** the key later (e.g. after a suspected compromise): put the new
>   key in `config.json`, then run `<exe> rotate-credential-key
>   -old-credential-key <current-key>` to re-encrypt the stored credential before
>   starting the server.

## API changes

**No API changes.** The Users list endpoint (`GET /api/v1/users`), the agent tag
endpoints (`PUT`/`GET /api/v1/agents/{id}/tags`) and the properties endpoints
(`GET`/`POST`/`PUT /api/v1/properties`) still return the stored values unchanged.
All stored-XSS fixes are applied at rendering time: the Users-table profile cells,
the node tag key/value text (and their `data-*` attributes), and the properties
name/description cells (and the `data-id` attributes) are now HTML-escaped. No
endpoint, field or response shape changed.

**Additive response field (backward compatible).** The error-group affected-nodes
response (`GET /api/v1/error_groups/{fingerprint}/nodes`) now includes an
additive `NodeName` field on each node entry, populated from the `agents` table
(falls back to the node id when no agent row matches). Existing fields are
unchanged, so existing consumers keep working; the Errors page now displays the
node name in the "affected nodes" table.

**Configuration change (operator-facing, not an API change).** A new
`dsc_pullserver.credential_encryption_key` value is added and is **required when a
configuration-repository credential is configured** (see the required action
above). It is held in `config.json` (outside the database). The existing
`GET`/`PUT /api/v1/scheduler/config` endpoints behave identically: `PUT` accepts a
new password or preserves the existing one (`""` or the masked placeholder), and
`GET` continues to return only the masked placeholder — the secret is never
returned.

**Database migration (automatic, not an API change).** The SAML federation fix
adds `saml_issuer`, `saml_subject` and `saml_subject_format` columns (and a
unique index on `(saml_issuer, saml_subject)`) to the `users` table. These are
applied automatically at startup for existing SQLite and SQL Server databases
(via `EnsureSAMLUsersSchema`, which also creates the index only after the
columns exist — see the startup-crash fix below), so no operator action is
required.

**Additive API endpoint (backward compatible).** A new read-only
`GET /api/v1/drift_events` endpoint is added for the drift-detection feature
(filters `status`, `agent_id`, `limit`, `offset`). No existing endpoint, field or
response shape changed.

**Additive configuration keys (operator-facing, not an API change).** The new
drift-detection feature adds `enable_drift_detection`,
`drift_detection_interval_mins`, `drift_transition_threshold`,
`drift_period_hours` and `drift_alert_repeat_minutes` under `dsc_pullserver`.
They are optional; the feature is off unless `enable_drift_detection` is set.

**Additive `dsc_settings` fields (backward compatible) + database priority.** The
drift-detection knobs can now also be managed through the existing
`GET`/`PUT /api/v1/dsc/settings` admin endpoint (and the `/web/admin/dsc_settings`
page), stored in the shared `dsc_settings` table so they are **consistent across
every application node** instead of diverging per node's `config.json`. Five
additive, **nullable** fields are added to the `DscSettings` DTO —
`drift_enabled`, `drift_detection_interval_mins`, `drift_transition_threshold`,
`drift_period_hours` and `drift_alert_repeat_minutes` (all optional; a `null`
value means "not configured"). The resolved precedence is **database >
`config.json` > built-in defaults**: an explicitly set DB value (even `false` /
`0`) wins, otherwise the value falls back to `dsc_pullserver.*` in `config.json`,
then to the defaults. No existing field or response shape changed.

**Database migration (automatic, not an API change).** The drift-detection
feature adds two new tables (`drift_state`, `drift_events`), and five nullable
drift columns to the single-row `dsc_settings` table. They are created / added
automatically at startup for existing SQLite and SQL Server databases; no
operator action is required.

**Additive API endpoint (backward compatible).** A new admin-only
`PUT /api/v1/error_groups/{fingerprint}/archive` endpoint is added to archive a
resolved error group (moves it out of the active view into the "Archived Errors"
view). No existing endpoint, field or response shape changed.

**Additive configuration key (operator-facing, not an API change).** The new
error-group auto-archive feature adds `dsc_pullserver.error_archive_resolved_after_days`
— the number of days after which a group left in `resolved` (and never seen
again) is automatically archived by the error-detection task. `0`/absent
disables auto-archive (the default).

**Additive configuration key (operator-facing, not an API change).** The SAML
identity fix adds `user_mapping.subject` — the stable SAML attribute used as the
immutable federated identity when the IdP issues a transient/entity NameID (see
the SAML section below). It is optional; without it a transient/entity NameID
IdP fails closed, and a stable-format NameID (persistent / e-mail / unspecified)
is used as before.

**Additive `dsc_settings` fields (backward compatible).** The drift-detection
scheduled task is now surfaced in the scheduled-tasks list
(`GET /api/v1/scheduler/config`) with its effective enabled state and next run
resolved from the database (`dsc_settings` with `config.json` fallback). No
existing scheduled-task field or response shape changed — drift detection simply
appears as an additional task in the list, and its "Configure" modal reads and
writes the existing `drift_enabled` / `drift_detection_interval_mins` fields via
`GET`/`PUT /api/v1/dsc/settings`.

## Changes

### Stored XSS: escape the custom-property name/description text

The property create/update handlers persist administrator-supplied `name` and
`description` values unchanged (`handlers/properties_api.go`). The authenticated
properties page retrieved those values and concatenated them into table-row HTML
before passing the result to `$('#propertiesTable tbody').html(tbody)`
(`web/properties.js`). A property name or description such as an `<img>` element
with an `onerror` handler therefore executed in the pull-server origin when any
authenticated user opened the properties page — the page is protected by web
authentication only, so an authenticated non-administrator can be the victim.

The property cells are now rendered through a page-local `esc` helper (the same
pattern used for the other stored-XSS fixes): `id`, `name`, `description`,
`priority` and the `data-id` attributes are HTML-escaped text, so markup can no
longer be interpreted. The per-node properties list (`web/node_properties.js`)
already rendered the property name via `jQuery.text()`, which is safe.

### Stored XSS: escape the node agent-tag key/value text

The admin-only tag write path (`PUT /api/v1/agents/{id}/tags`) accepts arbitrary
non-empty key and value strings and persists them unchanged. `renderAgentTags()`
concatenated those values into HTML text and, for administrators, into quoted
`data-key` / `data-value` attributes **without** applying the existing
`escapeHtml` helper; `renderAll()` then inserted the result with
`$('#agent-tags-block').html(...)`. A tag value such as an `<img>` element with an
event handler therefore executed in the pull-server origin when any authenticated
user opened the affected node. This is a cross-user stored-XSS issue: an
administrator (or compromised admin account) plants the tag, and a normal
authenticated victim executing the payload triggers same-origin requests.

The tag key and value are now passed through `escapeHtml` in both the array and
scalar render branches, including the `data-key` / `data-value` attributes, so
the cells and attributes are HTML-escaped text and markup can no longer be
interpreted. The tag-filter dropdown in the node list already escaped via `esc`.

### Stored XSS: escape the Users-table profile cells

The SAML login handler copies mapped email, given-name and surname claims directly
into the user profile and persists them (`handlers/saml_login.go`). `GET
/api/v1/users` returns those values, and `web/users.js` supplied them to
DataTables as ordinary string columns with no cell renderer, so DataTables'
default HTML-capable string-cell writer assigned the value directly to the cell
markup. A SAML-controlled value such as `<img src=x onerror=alert(1)>` therefore
executed when an administrator later opened the protected `/web/users` page. The
attacker only needs an ordinary permitted SAML account (provisioned with the
`user` role); administrator access is the victim context, not an attacker
prerequisite.

The Users table now renders every text column through a page-local `esc` helper
(the same pattern already used for the stored-XSS fixes on the node-name/report
and admin-audit tables), so the cells are HTML-escaped text and markup can no
longer be interpreted. The attacker-controllable columns are `first_name`,
`last_name` and `email`; the server-derived `created_at` / `last_logon_date`
columns are escaped too for defense in depth.

### Re-registration: reject an empty NodeName on an existing node

A caller possessing the DSC registration key could submit a registration body
without `AgentInformation.NodeName` while naming an existing agent in the URL.
Because the registration MAC (`ValidateDSCRegistrationKey`) covers only the body
hash and `x-ms-date` — not the URL path/agent ID — and `applyReregistrationPolicy`
treated an empty `NodeName` as "not applicable" and returned `allow` **before**
evaluating the re-registration controls, the existing-agent `UPDATE` then replaced
the target's stored `certificate_thumbprint` and retained its configuration
associations. A later certificate-bound configuration/report request would accept
the attacker's certificate for that agent.

`applyReregistrationPolicy` now **rejects (fail-closed)** a re-registration that
carries an empty or whitespace-only `NodeName` on an **existing** agent (the
URL-selected row), regardless of the configured mode, and records an audit entry
with the `empty_node_name` outcome. New enrollments (no agent row yet) and TEMP
migrations are unaffected. The URL agent ID is still not covered by the MAC, but
an empty `NodeName` can no longer slide past the re-registration policy to replace
an existing node's certificate binding.

### Windows installer: protect the installation tree against privileged code replacement

The Windows installer registers an executable and machine-wide uninstall values
that invoke a script from an installation directory whose ACL was neither
enforced nor validated. The service is registered without `-Credential`, so
Windows runs it as **LocalSystem** by default; the HKLM uninstall commands invoke
`scripts\uninstall-windows.ps1` with `ExecutionPolicy Bypass`. If that directory
was writable by a standard user or the service account, a low-privilege principal
could replace the service binary (later executed as LocalSystem) or the uninstall
script (later executed by an administrator), bypassing the script's own admin
check. The documented least-privilege setup explicitly granted the service
account write access to the installation directory, and the installer accepted
arbitrary writable custom paths.

The install and update scripts now **protect the installation tree** after
resolving and after populating it:

- The directory ACL is reset so only **Administrators** and **SYSTEM** can modify
  it (inheritance disabled, owner = `Administrators`). Any pre-existing grant to
  a standard user or the service account is revoked, and every copied/overwritten
  file inherits the protected ACL.
- The protection is applied both before and after copying content, since
  `Copy-Item` preserves the destination file's ACL.

Operators must **not** grant the service account write access to the code tree:
the writable data directory (SQLite DB, logs) belongs outside it, and the
default protected `Program Files` location is recommended. The installation
documentation has been updated accordingly (see
[Windows Deployment Best Practices](../installation.md)).

### JWT shared secret: fail closed on a guessable key (administrator session forgery)

A deployment that configured a short, low-diversity, or placeholder JWT shared
secret accepted that value as the HMAC signing key while emitting only a warning.
`ResolveJWTSecret` supplied the configured secret directly to JWT signing and
verification, and `assessSecret` (which detects weak values) reported results
only as `WARN [SECURITY]` lines and let the server continue. The JWT parser
accepts HMAC keys of any strength, so an attacker who guessed the key could forge
an HS256 token with a future expiry and an active administrator's subject, then
submit it as a bearer token or cookie. After signature verification, the admin
authorization check trusted the signed subject and granted administrator access
to the protected API/web routes.

The effective JWT signing key is now **validated at startup and fail-closed**:

- `FatalSecurityErrors` returns a fatal `ERROR [SECURITY]` (and the server
  refuses to start) when the effective JWT shared secret is below the minimum
  length, is a well-known placeholder, or has low character diversity — instead
  of merely warning.
- The same key resolution is now a **single source of truth**: `ResolveJWTSecret`
  honors the `JWT_SECRET` environment-variable override first, then
  `web_ui.shared_secret`, then `dsc_pullserver.shared_secret`. Every signing and
  verification path (`login`, the JWT auth middleware, `IsAdmin`, SAML and
  configuration-model endpoints) uses this one resolver, so a weak key cannot be
  used inconsistently and a strong `JWT_SECRET` override is validated too.
- Require an operator-generated random key of at least 32 characters
  (`scripts/Generate-SecureKeys.ps1`).

### SAML IdP metadata: require HTTPS and forbid transport downgrade (key substitution)

When SAML was enabled, the application accepted the configured IdP metadata URL
without requiring HTTPS and fetched it with Go's redirect-following default HTTP
client (`http.DefaultClient`). The fetched response was installed directly as the
SAML middleware's `IDPMetadata`, which is the source of the trusted IdP signing
certificate. An on-path attacker who could alter an HTTP response, or force an
HTTPS→HTTP redirect, could replace the IdP signing certificate and forge an
assertion for the configured administrator group, which the ACS route and
`SAMLLoginHandler` would map to the local `admin` role and sign into a JWT.

The IdP metadata URL is now validated and fetched securely:

- `ValidateSAMLMetadataURL` requires an **absolute HTTPS** URL with a non-empty
  host and fails closed otherwise (fail-closed). It is applied to every
  configuration source: `config.json` at startup and the admin
  `PUT /api/v1/saml/config` endpoint (which now rejects an insecure URL with a
  `400`).
- `InitSamlMiddleware` fetches the metadata with a **dedicated HTTP client**
  whose redirect policy rejects every redirect that downgrades to plain HTTP and
  restricts redirects to the configured IdP origin, so a redirect cannot point
  the trust decision at an attacker-controlled host.

### SAML accounts: bind to an immutable federated identity (mutable e-mail binding)

A valid SAML assertion was mapped to an existing SAML account using only its
asserted e-mail (`users` row selected by `email AND source='saml'`). The users
table persisted no SAML issuer, Subject, `NameID` or another immutable federated
identifier. If the IdP permits e-mail reassignment or a user-controlled e-mail
claim, a different principal receiving a formerly-used e-mail could take over the
prior principal's application account and its account-scoped authority.

A SAML account is now identified by its **immutable federated identity** — the
validated IdP issuer (entity ID from the fetched metadata) combined with a
**stable** assertion subject — never by the mutable e-mail:

- The `users` table gains `saml_issuer`, `saml_subject` and `saml_subject_format`
  columns plus a unique index on `(saml_issuer, saml_subject)`. The columns are
  added automatically at startup for existing databases (SQLite and SQL Server),
  so **no manual database migration is required**.
- `SAMLLoginHandler` resolves the account by `(issuer, subject)`. On login the
  e-mail, names and role are refreshed as **mutable profile data**; the identity
  binding is unchanged.
- **Subject stability (this is the login fix).** An assertion's Subject/`NameID`
  is only usable as an immutable identity when its format is *stable* — one
  whose value identifies the principal across logins (`persistent`, `email`, or
  `unspecified`). An IdP that issues a **`transient`** or **`entity`** NameID
  (e.g. Azure AD) re-issues a new opaque value on **every login**, so binding by
  that value produced a different identity per login and the second login no
  longer matched the first (breaking login). The handler now:
  - **prefers a configured `user_mapping.subject` claim** — a stable identity
    attribute such as Azure `objectidentifier` — as the immutable subject, and
    records the `saml_subject_format` as the claim marker;
  - otherwise falls back to the assertion Subject/NameID **only when its format
    is stable**;
  - otherwise **fails closed** (no session) instead of binding a transient value
    that would change on the next assertion.
- **One-time migration bridge**: an existing SAML account that has no federated
  binding yet (created before this fix) is bound to the incoming immutable
  identity on its next login. The bridge matches only rows with `source='saml'`
  and an unbound `saml_subject`, so it can never match a local account nor an
  already-bound account — after the first login the e-mail is no longer used for
  identity.
- **Transient-bound repair (gated on `user_mapping.subject`).** An account that
  was already bound (by the earlier binding) to a **transient/entity** NameID
  cannot match the new stable identity. When `user_mapping.subject` is
  configured, the handler **re-binds** such an account to the stable claim by
  e-mail — but **only** if the stored binding format is unstable (`transient`,
  `entity`, or an unknown/legacy value). A local account or an account already
  bound to a **stable** identity is never re-bound by e-mail, so a different
  principal cannot hijack it.
- If a different principal presents an e-mail that belongs to an already-bound
  account (stable identity), the login is **denied** (fail-closed): the prior
  principal's account and role are not reused, and the e-mail `UNIQUE`
  constraint prevents silently creating a second account on the same e-mail.

### SAML runtime disablement / trust rotation now revoke the live authentication path

The SAML configuration endpoint (`PUT /api/v1/saml/config`) updated the persisted
and in-memory configuration but left the startup-created SAML middleware and route
bindings active. `InitSamlMiddleware` made the enabled decision and loaded the IdP
metadata only at startup, and the registered SAML route handlers captured that
middleware in closures. Changing the configuration without restarting therefore
did not disable the old SAML flow, and `SAMLLoginHandler` did not check the
current enabled flag before signing the application JWT. An assertion accepted by
the retired or disabled IdP trust could continue establishing application
sessions until a restart.

The live SAML authentication path is now **atomically replaceable** and revoked
immediately on change:

- `InitSamlMiddleware` installs the middleware into a runtime holder
  (`SetSamlMiddleware`/`CurrentSamlMiddleware`) that the SAML routes dispatch
  through at request time — never a stale closure captured at startup.
- The SAML routes (`/web/login/saml`, `/saml/login`, `/saml/acs`,
  `/saml/metadata`, `/saml/`, and logout) resolve the **current** middleware on
  every request. When SAML is disabled the live middleware is removed, so these
  routes fail closed (no SAML authentication path), and a rotated IdP trust is the
  one used to validate assertions at the ACS immediately.
- `PUT /api/v1/saml/config` now **rebuilds the middleware from the proposed
  configuration before persisting anything**; if the build fails it returns an
  error and leaves the running configuration (routes, middleware and file)
  untouched — it never reports success for a change that did not take effect
  (fail-closed). On success it atomically installs the new middleware + IdP
  issuer.
- `SAMLLoginHandler` enforces the **current** `SAML.Enabled` state immediately
  before issuing the application JWT, so disabling SAML stops new sessions
  immediately.
- **Existing SAML-derived sessions are revoked at request time**: SAML login
  tokens carry a `src="saml"` marker and the IdP issuer they were minted under.
  The web and API JWT auth now reject a SAML-sourced token when SAML is disabled,
  or when its recorded issuer no longer matches the current issuer (trust
  rotation). Local/password sessions are unaffected.

> **Note.** SAML sessions issued *before* upgrading to this version were not
> minted with the `src`/`saml_issuer` marker and so cannot be revoked at request
> time. They expire within their normal 60-minute window; an operator who must
> revoke them immediately should restart the service after disabling SAML or
> rotating trust.

### Transitive dependency: `github.com/ProtonMail/go-crypto` (improper input validation)

`github.com/ProtonMail/go-crypto` is pulled in transitively (via the SAML
library `github.com/crewjam/saml`) and was pinned to `v1.1.6`. Versions
`1.0.0`–`1.4.0` do not properly validate a user-controlled elliptic-curve point
during encapsulation and may panic on malformed input instead of safely rejecting
it, enabling a denial of service and potential invalid-public-point abuse.

The dependency is upgraded to the patched **`v1.4.1`** (fixed in `1.4.1`). No
application code or API changed — it is a build-time dependency bump only.

### Release workflow: gate tag-triggered jobs and stop exposing a repository secret

The `mssql-test` job in `.github/workflows/release.yml` ran independently of the
workflow's `guard` job. A git tag is not bound to a branch, so a user who can push
a matching `v*` tag could point it at an **unmerged** commit containing malicious
Go test or package code. That job checked out the triggering tag and ran `go test
./internal/db/` with the repository secret `MSSQL_SA_PASSWORD` in its environment,
so the unattested code could read and exfiltrate the configured secret before the
guarded release path could block publication. The `zip-powershell` job likewise
checked out the triggering tag without being gated by `guard`.

The release workflow is now hardened:

- `mssql-test` **and** `zip-powershell` now declare `needs: guard`, so both only
  run after the guard job confirms the tagged commit is an ancestor of `main`.
  `build-windows` already had this dependency. Since `release` depends on all
  three, a release can now never be produced from a tag pointing at unmerged
  code.
- The `mssql-test` job no longer uses the `MSSQL_SA_PASSWORD` **repository
  secret**. The SQL Server container is local to the job and destroyed
  afterwards, so a **strong, ephemeral password is generated at run time**
  (`Aa1-<hex>`, satisfying SQL Server's password-complexity policy, shell-safe)
  and passed to both the container and the test as `MSSQL_TEST_PASSWORD`. No CI
  credential is exposed to the tested code.
- The container is started with `docker run` in a step (instead of a `services`
  block) so the generated password can be injected, with a local health-check
  loop awaiting readiness before the tests run. The integration test still reads
  `MSSQL_TEST_PASSWORD` and skips when it is absent.

### Release workflow: pin third-party GitHub Actions

The release workflow imported a third-party GitHub Action (`softprops/action-gh-release`)
by its floating major tag (`@v2`). A floating tag can be repointed at a
compromised revision, exposing the CI/CD to a supply-chain attack.

The action is now **pinned to a full commit hash**
(`3bb12739c298aeb8a4eeaf626c5b8d85266b0e65`, the commit the `v2` tag points at),
so only that exact revision can ever run. GitHub's first-party `actions/*` actions
used by the workflow are unaffected.

### Login rate limit: resolve the client from the trusted-proxy chain (right-to-left)

`ClientIP` honored `X-Forwarded-For` / `X-Real-IP` whenever the direct peer was a
trusted proxy, but took the **leftmost** value of `X-Forwarded-For` without
validating it or walking the proxy chain. With an append-style proxy (one that
appends the observed client address while leaving an existing header intact), a
request carrying an attacker-chosen `X-Forwarded-For` prefix reached the
application with that prefix intact and the proxy's observed address appended.
The login handler used this value as both the rate-limit check and failure key,
so an attacker could vary the prefix to get a fresh bucket per attempt and bypass
the five-failure block.

`ClientIP` now treats the forwarding headers as a **proxy chain**:

- The direct peer must still be a trusted proxy for the headers to be honored;
  otherwise the headers are ignored (as before).
- `X-Forwarded-For` is walked **right-to-left**, validating each entry with
  `net.ParseIP`, skipping entries that are themselves a trusted proxy, and
  returning the **first untrusted address** (the real client). A malformed /
  non-IP entry is rejected rather than used as the key.
- If no usable value remains (all entries trusted, malformed, or absent), the
  function **falls back to the direct peer** instead of arbitrary header text.
- `X-Real-IP` is honored only when it is a single valid IP.

Deployments with a proxy that overwrites/sanitizes the headers, and deployments
without a trusted proxy, are unaffected.

### Soft-deleted agents can no longer submit reports or pull configuration

`SoftDeleteAgent` moves a node to the trash by retaining the row and setting
`deleted_at`, but the certificate-binding lookup in `verifyNodeCertBinding`
selected the registered thumbprint by `agent_id` only, without requiring
`deleted_at IS NULL`. A holder of a trashed node's private key could therefore
continue submitting `SendReport` requests and update that node's reports,
heartbeat, report-derived state, reboot-derived state and error groups — the
lifecycle revocation that removes a node from the active lists did not revoke its
authenticated writes.

`verifyNodeCertBinding` now:

- rejects a soft-deleted agent **before any report is processed**, regardless of
  whether client-certificate validation is enabled (even a deployment that opted
  out of mTLS identity refuses a trashed node), and
- requires `deleted_at IS NULL` when looking up the registered certificate
  thumbprint, so a deleted row's certificate can never authenticate.

Because the binding is enforced consistently for every node-scoped endpoint, a
trashed node is refused alike when it tries to submit a report or pull its
configuration.

When a soft-deleted agent still attempts to communicate (a zombie LCM, a
certificate still present on the host, or a node trashed by mistake), the server
**raises a security notification** (`agent.deleted.communication`, severity
`medium`) so the operator is alerted that the trashed node is still trying to
reach the server. Repeated attempts deduplicate into a single open notification
whose `occurrence_count` is bumped.

### Node CSV export is restricted to administrators

`GET /api/v1/agents/export` was registered with `jwtAuthMiddleware` alone, while
neighbouring bulk agent operations are wrapped with `adminOnly`. A valid
non-admin JWT therefore allowed downloading a CSV of active or soft-deleted node
inventory (node names, agent identifiers, lifecycle and communication state,
certificate expiration, deletion metadata) — a bulk export that the documented
role model reserves for administrators.

The export route is now wrapped with `adminOnly` (server-side authority), and
`ExportAgentsCSVHandler` additionally checks `auth.IsAdmin` as a defensive
backstop, so the handler is safe even if it is ever wired without the
middleware. The "Export" control is also hidden for non-admins in the Nodes page
as a UI consistency measure; the server-side check remains the source of truth.

### Administrator API-token actions are attributed to the token owner

API-token authentication stores the authenticated user id as an `int64` in the
request context, while several admin handlers only accepted a string JWT subject
when selecting the audit actor. For API-token requests the string assertion
failed and the fallback actor `?` was written to `audit.user_email` and forwarded
to syslog — losing accountability on SAML configuration updates, user deletion,
activation/deactivation, password changes, node bulk operations, configuration
uploads/reverts/deletions, module operations and scheduled-task runs.

The handler-specific, string-only assertions were replaced with the shared
`currentUserEmail` helper, which resolves the actor from the request context for
both the JWT subject (string) and the API-token user id (`int64`, resolved to the
token owner's email via the `users` table), falling back to the raw subject and
handling a missing context gracefully. The affected audit rows and syslog events
now record the token owner's identity instead of `?`.

### Login endpoint no longer reveals active SAML accounts

`LoginHandler` queried the active users row with the attacker-controlled
username and returned a distinct error for an active SAML-backed account
(`Password authentication is not allowed for SAML users`) versus the generic
failure for a missing or inactive account. Because the login route is
unauthenticated, this created a response-based account / identity-provider
membership oracle.

`LoginHandler` now returns the same generic body (`Incorrect username or
password`), status and headers for a missing account, an inactive account, a
local account with a wrong password and an active SAML-backed account, so the
endpoint cannot be used to enumerate whether candidate accounts exist or use
SAML. The detailed reason is recorded only in the server-side audit log.

### Node Status badge reflects the last DSC report, not a config checksum check

The Nodes page Status badge is driven by `agents.state`. The `sendreport` path
sets it to `Success`/`Failure` from the outcome of the last applied DSC report
(`mof_applied=1`), while the GetAction path (`getdscaction_node.go`) overwrote it
to `OK` whenever the node's reported configuration checksum matched the stored
MOF. Because the LCM polls GetAction regularly, a node whose last applied report
was a `Failure` could be flipped back to `OK` on the Nodes page even though
`/web/node/...` still showed the failing report — the two views disagreed.

`getdscaction_node.go` now only promotes the state to `OK` when the node is not
already carrying a report-derived outcome: `Success` and `Failure` states are
preserved (they answer "did the last apply succeed"), the heartbeat
(`last_communication`) still updates on every poll, and registration states
(`pending_apply`, `waiting_for_registration`, empty) still transition to `OK`. A
later successful report updates the state to `Success` as before, so the badge
returns to OK when the node actually recovers.

### Configuration drift detection

The error-group machinery flags resources that **fail to apply** under a
configuration. A separate, related problem is **configuration drift**: a resource
that **was** applied to the desired state, then later observes a different state
on a configuration that has **not changed** — or oscillates between states across
successive reports. This is the "detect successive state change on period" rule:
state changes are only meaningful when the node's configuration identity is
stable, so changes caused by re-applying a **new** configuration are not drift.

Drift detection runs **incrementally at report ingestion** (in the same
transaction that records the report/error groups), so it costs O(resources) per
report rather than rescanning history:

- **Stable configuration identity.** The report's `StatusData[].CurrentChecksum`
  (the MOF checksum) is used as the configuration identity. Every
  `(agent_id, config_checksum, resource_id)` tuple is tracked independently, so a
  resource is only ever compared against its **own** last state under the **same**
  configuration — a config change starts a fresh comparison and never produces a
  drift event.
- **`drift_state`** (one row per agent/config/resource) records the last observed
  state, a windowed transition counter and the last flip time. On each report the
  current state is compared to the last; no change is a no-op.
- **`drift_events`** (one row per agent/config/resource) records an open/resolved
  drift event. A resource that was **in the desired state** and is now **not** is
  flagged as a **`regression`**; a resource that oscillates more than the
  configured threshold of state flips within the period is flagged as a **`flip`**
  (preferred, as it signals instability). When the resource returns to the desired
  state, the open event is resolved.
- A resource that is simply **failing and never observed compliant** is an apply
  error and is handled by the error groups (not drift), so the two signals do not
  overlap.

Alerting is handled by a new periodic **`drift_detection`** scheduled task (gated
on `enable_drift_detection`, default interval 5 minutes) that re-emits open
events subject to `drift_alert_repeat_minutes` deduplication. Open events are
listed on the Errors page (new "Configuration drift" section) and via
`GET /api/v1/drift_events`. No existing endpoint or response shape changed, and
the feature is off unless explicitly enabled.

The drift-detection knobs are resolved with **database (dsc_settings) priority**,
falling back to `config.json` then to the built-in defaults. In a multi-node
deployment, set them once through `GET`/`PUT /api/v1/dsc/settings` (or the
`/web/admin/dsc_settings` page) so every application node sees the same values;
a knob left as `null` (not configured) still inherits from `config.json`. The
`drift_detection` periodic task and the report-ingestion path both use this
resolved configuration.

### Startup crash on an existing database: create the SAML federation index idempotently

The SAML binding fix added a `CREATE UNIQUE INDEX` on `(saml_issuer,
saml_subject)` directly in the base schema files
(`db/schema_sqlite.sql`, `db/schema_mssql.sql`). On an **existing** database,
`CREATE TABLE IF NOT EXISTS users` is a no-op, so the `saml_issuer` /
`saml_subject` columns are not present and the unconditional index statement
failed at startup — `MSSQL 1913` (the index already exists) / SQLite
"no such column" — causing the server to refuse to start (an upgrade-regression
for deployments that already had these columns).

The index statements are **removed from the base schema files**, and the index is
now created **idempotently** by `EnsureSAMLUsersSchema` (which first adds the
`users` columns when missing, then creates the index). Each migration step runs
as its own guarded statement, so the upgrade no longer crashes. Fresh databases
are unaffected: the columns are present in `CREATE TABLE users` and
`EnsureSAMLUsersSchema` creates the index.

### Error groups: archive, reopen on reappearance, and auto-archive

The Errors page showed every error group ever seen, with no way to retire a
resolved group — an operator could not clear a resolved recurring error from the
active view without it being re-listed, and groups that stopped recurring
cluttered the active list indefinitely.

Error groups now support an archive lifecycle:

- The `error_groups` table gains an `archived` column (idempotent schema
  migration via `EnsureErrorGroupsSchema`, applied automatically at startup).
- A new admin-only `PUT /api/v1/error_groups/{fingerprint}/archive` endpoint
  archives a group, moving it out of the active view into the "Archived Errors"
  view.
- An **archived group that reappears on a report is unarchived**
  (`archived=0`) and set back to the new `reopened` status, so it surfaces again
  in the active view — an operator cannot hide a group that is still occurring.
- **Auto-archive**: the error-detection task archives resolved groups idle for
  more than `dsc_pullserver.error_archive_resolved_after_days` (default `0` =
  disabled).
- `/web/errors` switched to a **server-side DataTable**, computing detection only
  for the rows of the current page (`ComputeGroupDetectionScoped`) rather than
  over the whole set, so the page stays responsive as the archive grows. A
  "Reopened" status badge/filter and an "Archived Errors" toggle button are
  added to the UI.

### Drift detection surfaced in the scheduled-tasks UI

`drift_detection` ran as a scheduled task but was not shown in the
scheduled-tasks list, so an operator could not see whether (or when) it was
enabled without inspecting `config.json`.

The drift task is now **registered in the scheduled-tasks list** (`GET
/api/v1/scheduler/config`) with its enabled state and next run resolved from the
database (`dsc_settings` via `ResolveDriftConfig`), reflecting the effective
configuration (database > `config.json` > default). A "Configure" modal for
drift detection (Enabled tri-state inherit/on/off + detection interval, blank =
inherit) reads and writes `/api/v1/dsc/settings`, merging into the full row so
unrelated DSC settings are preserved. No existing scheduled-task field or
response shape changed.

## Impacted files

- `web/node.js`
- `web/users.js`
- `web/properties.js`
- `handlers/reregistration_policy.go`
- `scripts/install-windows.ps1`
- `scripts/update-windows.ps1`
- `internal/auth/jwt_secret.go`
- `internal/auth/security_check.go`
- `internal/auth/isadmin.go`
- `internal/auth/saml.go`
- `internal/auth/auth.go`
- `internal/routes/web_routes.go`
- `handlers/saml_config_api.go`
- `handlers/saml_login.go`
- `handlers/web_jwt_auth.go`
- `handlers/user_api.go`
- `go.mod` / `go.sum` (dependency upgrade: `github.com/ProtonMail/go-crypto` → `v1.4.1`)
- `.github/workflows/release.yml` (gate tag-triggered jobs on `guard`; ephemeral SQL-test password; pin third-party action)
- `internal/auth/login_ratelimit.go` (trusted-proxy client resolution right-to-left)
- `internal/auth/login_ratelimit_test.go` (regression tests: spoofed prefix / proxy chain / malformed)
- `handlers/dsc_node_auth.go` (reject soft-deleted agents before processing; `deleted_at IS NULL` in the binding lookup; security notification on contact)
- `handlers/dsc_node_auth_softdelete_test.go` (new: soft-delete rejection + notification tests)
- `internal/routes/web_routes.go` (export agents route wrapped with `adminOnly`)
- `handlers/export_agents_csv.go` (internal `auth.IsAdmin` backstop on node CSV export)
- `web/nodes.js` (hide the CSV export control for non-admins)
- `handlers/export_csv_injection_test.go` (seed admin context; new non-admin forbidden test)
- `handlers/error_groups_api.go` (`currentUserEmail` now resolves the int64 API-token id and guards a nil DB)
- `handlers/getdscaction_node.go` (preserve report-derived `Success`/`Failure` node state; GetAction no longer flips a failing node back to `OK`)
- `handlers/dsc_integration_test.go` (new: `TestGetDscAction_PreservesReportFailure`)
- `internal/db/error_groups.go` (affected-nodes query now joins the agent node name; `ErrorOccurrence.NodeName`)
- `internal/db/error_groups_test.go`, `handlers/error_groups_api_test.go` (node-name assertions)
- `web/error_groups.js` (render the node name in the affected-nodes table)
- `handlers/user_api.go`, `handlers/saml_config_api.go` (audit actor resolved via `currentUserEmail`)
- `handlers/agent_api.go`, `handlers/agent_bulk_api.go`, `handlers/configuration_model_api.go`, `handlers/configuration_model_revert.go`, `handlers/module_delete.go`, `handlers/module_upload.go`, `handlers/scheduler_config_api.go` (API-token actor resolution for audit attribution)
- `handlers/user_api_apitoken_actor_test.go` (new: API-token actor resolution tests)
- `handlers/user_api.go` (unify login failure responses; API-token actor resolution)
- `handlers/login_oracle_test.go` (new: login oracle / unauthenticated enumeration tests)
- `internal/db/mssql_integration_test.go` (comment: CI job location)
- `internal/db/saml_federation.go` (new: immutable federated lookup + migration bridge)
- `db/schema_sqlite.sql`
- `db/schema_mssql.sql`
- `internal/db/initdb.go`
- `internal/cryptosecret/cryptosecret.go` (new: AES-256-GCM at-rest encryption)
- `internal/db/configuration_repo_settings.go`
- `internal/schema/appconfig.go`
- `main.go`
- `credential_key.go` (new: `rotate-credential-key` subcommand)
- `scripts/Generate-CredentialEncryptionKey.ps1` (new)
- `doc/Configuration.md`, `doc/dscpull/configuration-repo.md`,
  `doc/installation.md`, `doc/release_v1.13.2.md`
- `internal/db/drift.go` (new: incremental drift detection, `ApplyDriftTx`, `ListDriftEvents`, `RunDriftDetection`, `EnsureDriftSchema`; `ResolveDriftConfig` + `DriftConfig` for the DB-first precedence)
- `internal/db/drift_test.go` (new: regression / flip / resolve / no-checksum / alert dedup tests)
- `internal/db/drift_config_test.go` (new: `ResolveDriftConfig` precedence / defaults tests)
- `internal/db/dsc_settings.go` (drift columns in the `DscSettings` struct + Get/Save SQL)
- `internal/db/dsc_settings_schema_ensure.go` (add the five nullable drift columns to existing `dsc_settings` tables)
- `internal/db/dsc_settings_test.go` (test `dsc_settings` schema now includes the drift columns)
- `db/schema_sqlite.sql`, `db/schema_mssql.sql` (drift columns on the `dsc_settings` table, alongside the new `drift_state` / `drift_events` tables)
- `handlers/dsc_settings_api.go` (additive nullable drift DTO fields + validation)
- `templates/dsc_settings.tmpl`, `web/dsc_settings.js` ("Drift detection" section on the DSC settings admin page)
- `main_tasks.go` (`drift_detection` task resolves its knobs from `dsc_settings` with config.json fallback)
- `handlers/sendreport.go` (resolve drift config from `dsc_settings` at report ingestion, with config.json fallback)
- `handlers/drift_api.go` (new: `GET /api/v1/drift_events`)
- `handlers/drift_api_test.go` (new: drift-events handler tests)
- `internal/db/initdb.go` (call `EnsureDriftSchema`)
- `internal/schema/appconfig.go`, `config_example.json` (drift-detection configuration keys)
- `internal/routes/web_routes.go` (`GET /api/v1/drift_events`)
- `templates/error_groups.tmpl`, `web/error_groups.js` (Drift UI: "Configuration drift" section)
- `web/node.js` (reorder "Resources Not In Desired State" above "Resources In Desired State", add "(After apply)" to both section titles)
- `db/schema_mssql.sql`, `db/schema_sqlite.sql` (move the SAML federation index out of the base schema; add the `saml_subject_format` column)
- `internal/db/saml_federation.go` (new: immutable federated lookup + migration bridge; `saml_subject_format`, `GetUnstableSamlUserByEmail`, `RebindUnstableSamlUser`, `IsUnstableSAMLBindingFormat`)
- `internal/db/saml_federation_test.go` (new/updated: unstable-format and re-binding tests)
- `handlers/saml_login.go` (stable-subject resolution via `user_mapping.subject`/stable NameID; transient-bound repair; fail-closed on an unstable identity)
- `handlers/saml_login_test.go` (new: transient rejection, transient-bound repair, no-hijack tests)
- `internal/auth/saml.go` (`StableSAMLNameIDFormats` + `IsStableSAMLNameIDFormat`)
- `internal/schema/appconfig.go` (`SAMLAttributeMapping.Subject`)
- `doc/SAML.md`, `doc/webui/authentication.md`, `doc/example/config/config_saml.json` (`user_mapping.subject`)
- `handlers/error_groups_api.go` (new: `PUT /api/v1/error_groups/{fingerprint}/archive`)
- `handlers/error_groups_datatable.go` (new: server-side Errors DataTable, scoped detection)
- `internal/db/error_groups.go`, `internal/db/error_groups_test.go` (archived column, unarchive/reopen, auto-archive)
- `internal/db/error_groups_schema_ensure.go` (new: idempotent `archived` column migration)
- `internal/db/initdb.go` (call `EnsureErrorGroupsSchema`)
- `internal/schema/appconfig.go` (`ErrorArchiveResolvedAfterDays`)
- `main_tasks.go` (auto-archive resolved groups; drift task surfaced)
- `handlers/scheduler_config_api.go`, `templates/scheduler_config.tmpl`, `web/scheduler_config.js` (drift detection in the scheduled-tasks list + Configure modal)
- `internal/routes/web_routes.go` (`PUT /api/v1/error_groups/{fingerprint}/archive`)

### Credential-at-rest: encrypt the configuration-repository Git credential

The scheduler configuration stored the Git repository password/token
(`repository_password`) in **plaintext** in the `configuration_repo_settings`
table (SQLite `TEXT` / MSSQL `NVARCHAR`). Masking was applied only when
serializing the API response and did not protect the database file, backups,
exports or database readers. Anyone who obtained read access to the database
could recover the external Git credential and reuse it (read access → private
repo contents; write-scope credential → repository tampering).

The credential is now **encrypted at rest** with AES-256-GCM
(`internal/cryptosecret`):

- A new `dsc_pullserver.credential_encryption_key` holds the key **outside the
  database** (in `config.json`, gitignored and written `0600`). Generate it with
  the new [`scripts/Generate-CredentialEncryptionKey.ps1`](../../scripts/Generate-CredentialEncryptionKey.ps1).
- `SaveConfigurationRepoSettings` encrypts the credential before binding it to the
  database; `GetConfigurationRepoSettings` decrypts it only in memory. The Git
  sync path (go-git HTTP BasicAuth) continues to use the decrypted value at the
  point of use — no endpoint or response shape changed.
- The stored value is versioned (`enc:v1:`), so **legacy plaintext rows are
  detected and automatically migrated to ciphertext on first start**.
- **Fail-closed**: if a repository credential is configured but the key is
  missing, the server refuses to start (instead of silently running with or
  writing a plaintext credential). A credential that cannot be decrypted with the
  configured key (e.g. a rotation not yet applied) also aborts startup.
- **Rotation**: the new `rotate-credential-key` subcommand re-encrypts the stored
  credential with a new key (old key supplied via `-old-credential-key` or the
  `DSC_CREDENTIAL_KEY_OLD` environment variable), so a leaked/weak key can be
  replaced without a plaintext storage window.
