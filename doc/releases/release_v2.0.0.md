# Release v2.0.0

Date: 2026-12-27

**Major release.** go-dsc-pull 2.0.0 completes the security hardening started
in the 1.12–1.16 series, finishes the progressive-rollout plan, cleans up the
database and logging paths, and fixes the documentation. The database schema is
changed once (migration `0002_v2_0_0`); a server that has never run 2.0.0 will
refuse to start against a database that is already newer than the binary.

## Known issues

- Only the first configuration of a node, in alphabetical order, goes through the gates.
  A new version of another one can reach the last ring without any validation. Link one
  configuration per node until this is fixed ([#37](https://github.com/openinfraops/powershell-dsc-pullserver/issues/37)).
- A manual freeze and the global pause have no effect on a ring whose gate is disabled ([#38](https://github.com/openinfraops/powershell-dsc-pullserver/issues/38)).
- A new node can close the next rings before it could report ([#39](https://github.com/openinfraops/powershell-dsc-pullserver/issues/39)).
- The first download of a new node is not recorded as served ([#40](https://github.com/openinfraops/powershell-dsc-pullserver/issues/40)). An approval can
  then still be undone, and a first apply that fails without reporting a checksum is not
  counted as a failure of the ring: if the ring is frozen, that node cannot retry.
- A node in maintenance can still download its configuration ([#41](https://github.com/openinfraops/powershell-dsc-pullserver/issues/41)).
- The console can show another gate state than the one nodes get ([#12](https://github.com/openinfraops/powershell-dsc-pullserver/issues/12), [#42](https://github.com/openinfraops/powershell-dsc-pullserver/issues/42)).
- "Recompute configuration" compiles nothing when compile-on-registration is off ([#7](https://github.com/openinfraops/powershell-dsc-pullserver/issues/7)).
- Compiling a single node takes the latest pushed commit, even if no ring validated it yet
  ([#53](https://github.com/openinfraops/powershell-dsc-pullserver/issues/53)). This also happens after a certificate change.
- A node that downloads its configuration during an import can receive the new version
  before its ring allows it ([#54](https://github.com/openinfraops/powershell-dsc-pullserver/issues/54)).
- The automatic `system` approval of a manual ring can ignore a late node when the database
  fails to read its checksum ([#55](https://github.com/openinfraops/powershell-dsc-pullserver/issues/55)).
- When some nodes fail to compile, the others are still published. If the failure is in an
  upstream ring, the next ring can get a version that the upstream ring never received
  ([#56](https://github.com/openinfraops/powershell-dsc-pullserver/issues/56)).
- The rollout monitor runs many queries per node ([#15](https://github.com/openinfraops/powershell-dsc-pullserver/issues/15)). On a large fleet, check that a
  pass stays well under a minute.
- `uninstall-windows.ps1 -KeepConfig` may stop halfway ([#60](https://github.com/openinfraops/powershell-dsc-pullserver/issues/60)). Copy `config.json` by hand
  before you uninstall.
- The server does not start when SAML is enabled and the identity provider cannot be reached
  ([#61](https://github.com/openinfraops/powershell-dsc-pullserver/issues/61)).
- A module can be deleted while a configuration still needs it ([#72](https://github.com/openinfraops/powershell-dsc-pullserver/issues/72)).
  A node that does not have it yet can then no longer apply its configuration. Check the
  configurations that use a module before you delete it.
- An empty file, or any text in a file named `.mof`, is accepted as a configuration
  ([#69](https://github.com/openinfraops/powershell-dsc-pullserver/issues/69)). Check the file before
  you upload it. An empty MOF that comes from the Git compilation is refused.
- `PUT /api/v1/configuration_models/{id}` keeps neither the previous version nor an audit
  entry ([#67](https://github.com/openinfraops/powershell-dsc-pullserver/issues/67)). Upload the new
  version with `POST` instead. The console does not use this route.
- With PowerShell 7, an unrelated commit can publish a new version of configurations that
  did not change ([#70](https://github.com/openinfraops/powershell-dsc-pullserver/issues/70)). Their
  nodes download again and the rings start a new deployment.
- A running synchronisation cannot be stopped from the console
  ([#95](https://github.com/openinfraops/powershell-dsc-pullserver/issues/95)). It ends by itself after
  5 minutes for the Git step, or 30 minutes for the compilation.

## Breaking changes

> Read these first. They change the behaviour of an existing deployment on
> upgrade, or the schema, or the API contract.

1. **The rollout/quarantine model is now the default for a fresh install.**
   `quarantine_enabled` is `1` on a **fresh** database and `0` on an **upgrade**
   (a database that already holds agents keeps the pre-2.0.0 behaviour until an
   administrator opts in). When it is on, a node with **no tag** is quarantined
   (never served a configuration) until an admin tags it or forces it into a
   ring with a justification. This is a secure-by-default change that does not
   affect existing fleets until the switch is turned on.
2. **Strict registration validation is the default on a fresh install.**
   `registration_validation_mode` is `strict` on a **fresh** database and `lax`
   on an **upgrade**. In `strict` mode a malformed `AgentId` or an
   empty/whitespace `NodeName` is **rejected** with `400` (and audited); `lax`
   keeps the v1.16 log-only behaviour.
3. **Name-only group rules become inert `both` rules.** A rule that matched only
   on the node name (`match_on = 'name'`) is converted to `both` in the 2.0.0
   migration. A `both` rule requires a tag **and** the name regex to match, so a
   name-only rule (which R3 forbids) no longer places nodes. Review your
   `group_rules` after upgrading.
4. **`ConfigurationContent` now returns `403` for a quarantined or gated node.**
   A node that is quarantined (no tag) or whose deployment-ring gate is closed is
   refused its configuration with `403` instead of being served it. A database
   error on this path returns `503` (fail-closed), never a silent success.
5. **The `mysql` and `postgres` database drivers are no longer accepted.**
   Only `sqlite` and `mssql` are supported; an unsupported `database.driver` is
   refused at start-up with a clear error.
6. **The `POST /api/v1/scheduler/.../run` routes start the task in the background.**
   They answer `202` at once with `{"status": "started", "task": "..."}`, and `409` when
   the same task is already running. They used to wait for the end of the task and to
   return its result (`deleted`, `purged`, `trashed`, `pruned`, `updated`, `message` or
   the latest release). A script that needs the result must read
   `GET /api/v1/scheduler/tasks`: see "Run a task now" in `doc/APIv1.md`.

### Stability contract (2.x)

For a major version, the following are considered **stable** for the 2.x line;
changing them will need a new major version:

- the **REST API** (`/api/v1/**`) — additive evolution, but existing routes,
  methods and field names stay;
- the **node-context file** handed to the configuration compiler (it may be
  extended for incremental compilation, but existing fields stay);
- the **database schema** — migrations are append-only and forward-only; a
  database newer than the binary is refused;
- the **tags/rings classification contract** — who may classify (admin-only
  writes), the resolution order (forced assignment → first matching rule →
  quarantine → orphan), the matching priority (`position` → rule `priority` →
  rule `id`), the case-insensitive tag matching and the empty-rule-value
  semantics are frozen for 2.x; later behaviour is additive-only (a new optional
  setting, off or neutral by default), never a re-interpretation of an existing
  rule.

## API changes

- `GET /api/v1/modules/{name}` now compares version components numerically
  by default and with `?latest=1`, so `10.0.0` wins over `9.1.0`. Latest
  lookups skip unparseable versions. Exact version requests are unchanged (#65).

**New fields (additive):**

- `GET/PUT /api/v1/dsc/settings` — `log_level` (`"debug" | "info" | "warn" |
  "error"`, default `info`) and `saml_allow_mutable_nameid` (boolean). `PUT`
  rejects an unknown `log_level` with `400`.
- `POST /api/v1/agents/{id}/reject-reregistration` — admin only; discards a pending
  re-registration. `GET /api/v1/agents` gains `pending_reregistration`.
- `GET /api/v1/groups/overlaps` — admin only; lists rings whose matching
  priority can overlap (a ring that is upstream of another matched ring is
  flagged `High`).

- `GET /api/v1/scheduler/tasks` — each task gains `running`.
- `GET /api/v1/rollout` — each ring's `progress` gains `awaiting_first_report` and
  `awaiting_first_report_names` (names for administrators only).

**Behavioural (non-additive):** `ConfigurationContent` may now return `403` or
`503` per the breaking changes above. `DELETE /api/v1/groups/{id}` may return `409`,
`POST /api/v1/rollout/gates/{id}/force` may return `409` when a configuration is
published at the same moment, and the `status` returned by `POST /api/v1/rollout/gates/{id}/unfreeze` is the real
state of the gate, no longer always `open`. `DELETE /api/v1/configuration_models/{id}`
now also returns `403` when a node uses the configuration under a name that differs
only by case (previously it deleted the configuration on SQLite).

## Changes

### Fail-closed serving paths (SEC1)

- `AgentQuarantineState`/quarantine and the rollout gate are enforced fail-closed
  on the DSC serving paths (`ConfigurationContent`, `ModuleDownload`,
  `GetDscAction`): a database error on the path is a `5xx`, never a silent
  success, and a quarantined/gated node is refused with `403`.
- The DSC serving-path handlers (`register.go`, `certificate_rotation.go`,
  `sendreport.go`) no longer ignore database errors on the fail-open reads
  (`db.QueryOptional` treats only `sql.ErrNoRows` as absent).

### Identity and safe names (SEC2)

- `AgentId` is canonicalised (lower-case, dashed) on registration and lookup;
  a case-insensitive unique index protects the `agents` table.
- Node and configuration names are validated against a safe charset before they
  are used as a filesystem path or passed to the compiler (`validNodeName`); an
  unsafe name is rejected in `strict` mode and audited in `lax` mode.
- The 8 child tables that carry `agent_id` are expected to store the canonical
  form; the boundary (`ExtractAgentId`/`CanonicalAgentID`) normalises it.

### Progressive rollout — step 2 (FN2/FN5)

- **Transitive gate dependencies**: a dependency is satisfied only when its
  nodes are validated at `promotion_percent` **and** its own gate is not blocked
  (recursively), so a ring opens only when every upstream ring has both
  validated and opened.
- **Observation window**: `observation_minutes` is honoured before a "manual
  promotion" check; a forced-open gate is version-scoped and short-circuits the
  window. `group_gate` gains `satisfied_since`/`satisfied_version`.
- **Matching priority is visible** and overlaps are deliberate: `MatchingGroups`
  orders by `position` → rule `priority` → rule `id`, and
  `GET /api/v1/groups/overlaps` surfaces rings whose winner is upstream of
  another matched ring.

### Manual promotion approval (item 6)

- A ring set to `promotion_mode = "manual"` stays in `manual_wait` once its
  dependencies and observation window are satisfied — ready but not released —
  until an administrator **approves** it for that configuration version.
- New admin endpoints: `POST /api/v1/rollout/gates/{id}/approve` and
  `.../unapprove` (mandatory `reason`, **409** on a bad precondition).
- The approval is recorded on the gate (`approved_version`, `approved_by`,
  `approved_at`, `approved_reason`) and is **version-scoped**: a newer
  configuration resets it, so an approval never carries over to a different
  version.
- `unapprove` is refused (**409**, naming the affected node count) as soon as any
  node of the ring has been served the current version since the approval
  (`agents.served_at`) — the release is no longer recallable (use **Freeze**).
- Distinct from an emergency **force**: an approval only releases a ring that is
  already ready and never touches the `forced_*` columns. A frozen ring wins over
  an approval.
- Front end: the rings overview shows a "Waiting for approval" badge and counts
  rings that need an action; the ring detail shows "Approve promotion" only in
  `manual_wait` and "Undo approval" only while the ring is open through an
  approval (not a force).
- Audited (`rollout.gate.approve` / `rollout.gate.unapprove`) and historized
  (`manual_open` / `approval_revoked` gate events).

### Progressive rollout — rc3 (pre-enrolled nodes)

- **Non-enrolled nodes no longer block a ring.** A pre-enrolled node (state
  `waiting_for_registration`, the `TEMP-*` identity, or the legacy
  `pending_enroll`) has never registered and never reports, so it no longer
  counts in a ring's numerator or denominator. Previously such a node stayed in
  `Missing` for ever, lowered the promotion ratio and could keep a downstream
  ring closed (e.g. `blocked by "recette": 50% validated < 100%; awaiting:
  <pre-enrolled node>`). The ring list and detail now show them as
  **"N pre-enrolled (not counted)"** (`progress.not_enrolled`; the names are
  admin-only via `not_enrolled_names`), and they never appear in `missing_nodes`
  or in a blocking reason's `awaiting` list. A ring that holds only pre-enrolled
  nodes reads as **empty** and follows `empty_dependency` (default `block`),
  with the reason `no enrolled node (N pre-enrolled)` so it is not mistaken for
  a rule typo. A node in `pending_reregistration` still counts (it was enrolled
  before; blocking is the safe side). Pre-enrolled nodes are not pinned by a
  version-scoped deployment window, so one that enrols during an open roll joins
  the next version. Serving rules are unchanged: a pre-enrolled node still
  receives nothing until it registers.

### Progressive rollout — rc3 (ring detail counters)

- **Ring detail no longer shows 0/0/0 or "N/A".** The ring detail page read the
  materialized `group_gate` row, whose `applied_members`/`validated_members`/
  `total_members` were never written (they stayed `0`), so a ring that the list
  showed open at `3/6` rendered as `Members: 0 applied / 0 validated / 0 total`
  and `Validated: N/A`. `ensureGroupGateRefreshed` now persists the three
  counters from the same live progress the list uses (one extra aggregated query
  per refresh), so the materialized row, any export and the audit history read
  the same numbers as the list. The detail recap labels are renamed so the two
  percentages cannot be confused: **"Members applied / validated / total"** and
  **"Ring validation"** (`validated/total`, `N/A` when empty) versus **"Gate
  promotion"** (the percent the gate itself uses, forced to 100 when open).

### Quarantine switch in the console (item 2)

- The DSC settings page now exposes the `quarantine_enabled` switch, previously
  reachable only through the API or SQL. It sits in the "Deployment group
  management" tab with an explanation (a node with no ring tag is not served;
  new installs default to on, upgrades to off) and a link to the rollout guide.
- Enabling on a fleet that has tagless nodes still requires the explicit
  confirmation: the server answers **409** with `would_quarantine`, the console
  shows a dialog naming the count and resends with `quarantine_confirm_count`.
  When nothing would be quarantined the switch flips without a prompt.
- Disabling warns that tagless nodes are served again once their membership is
  recomputed (the monitor / next membership refresh). Both transitions are
  audited (`quarantine.enable` / `quarantine.disable`).

### Empty upstream ring (item 3)

- The ring policy panel adds **"If the upstream ring has no active node"**:
  `Block (recommended)` — the safe default so a rule typo or an accidentally empty
  upstream ring keeps the ring closed — or `Let this ring through`. Switching to
  "let through" asks for a confirmation, because a version can then reach the ring
  with no upstream validation.
- The gate reason for an empty-upstream block already names `empty_dependency`;
  the console now links it to the policy control in one click.

### Console session: expiry and renewal (item 7)

- **New renewal endpoint** `POST /api/v1/session/refresh` (cookie-authenticated,
  CSRF-protected). It re-reads the user from the database (active flag, current
  role), issues a new JWT and cookie, and keeps the **absolute session start**
  (`auth_time` claim set at login). It refuses `401` when the absolute maximum is
  exceeded or the user is inactive, refuses tokens issued from an
  `Authorization` header (API clients keep their own token), and keeps SAML-issued
  sessions through runtime revocation. `session.refresh` is audited only on
  denial.
- **Two config settings** (under `web_ui`): `session_idle_minutes` (default `60`)
  and `session_max_hours` (default `12`). The token/cookie idle lifetime is the
  former; the absolute maximum from session start is the latter.
- **No sliding renewal** and no renewal on background traffic: the browser renews
  only on **user activity** (click, key press, submit), throttled to once per
  5 minutes and only once less than half the idle lifetime remains. A forgotten
  tab is not kept alive for ever.
- **Expiry is surfaced**: `/api/v1/my` and the login response now return
  `session_expires_at`, `session_max_expires_at` and `session_idle_minutes` (the
  cookie stays `HttpOnly`, so these are the only way the client sees expiry).
- **One shared client wrapper** `jwt_session.js` (loaded on every page): a global
  `apiFetch()` and the existing jQuery `ajaxError` hook detect `401` and show a
  "Your session has expired" modal with a "Sign in again" button that goes to
  `/web/login?next=<current relative path>`, instead of silent errors or abrupt
  redirects. `next` is validated same-origin and under `/web` (no scheme, no
  `//`, no backslash, no `..`) both server-side and client-side. `rollout.js`,
  `deployment_rings.js`, `notifications.js` and `user_session.js` were converted
  to the wrapper.
- **Warning banner** "Your session expires in N min" with a "Stay signed in"
  button appears 5 minutes before expiry, but only for a tab that has had user
  activity.
- **Cleanup**: the dead `saml_jwt.js` script and `saml_jwt.tmpl` template (URL/
  `localStorage` token handling no longer produced by any handler) were removed.
- **Observability**: authentication refusals are logged via `slog` with a reason
  (`expired`, `invalid_signature`, `inactive_user`, `saml_revoked`, `missing`,
  `invalid_api_token`, `max_exceeded`, `api_client_refused`, `cross_origin`) and counted in a new
  `auth_rejections_total{reason}` metric; the web middleware's French
  `fmt.Printf` was replaced and the log is rate-limited per reason so an expired
  tab polling does not flood it. See `doc/webui/authentication.md`.

### Database and storage (OPT1/OPT2/OPT3)

- **SQLite is opened in WAL mode** (`journal_mode=WAL`, `busy_timeout=5000`,
  `synchronous=NORMAL`, `foreign_keys=1`) with a larger pool. Transactions take the
  write lock when they begin, so concurrent reports wait for each other instead of
  failing with "database is locked". WAL creates `-wal`/`-shm`
  files next to the database; back up all three and do not put the database on a
  network share (see `doc/webui/storage.md`).
- **The per-poll node read is consolidated** to two queries (one on `agents`,
  one on `agent_configurations`) via `loadNodeRow`, and it fails closed on a
  database error instead of serving zero values.
- **Hot-path indexes**: `agents(node_name)` and the lower-cased configuration
  name (`configuration_model(LOWER(name))` in SQLite, a persisted `name_lc` in
  SQL Server).
- **`Dialect` interface** centralises the UTC `now` expression and the
  LIMIT/OFFSET vs OFFSET…FETCH pagination, so a query builder is exercised the
  same way on both dialects; the `mysql`/`postgres` branches are gone.

### Fixes made between rc2 and rc3

- **Upgrade from v1.16 on SQLite.** A database whose `AgentId` values are in upper
  case no longer stops on `FOREIGN KEY constraint failed`. Node properties and error
  occurrences follow the node. `migrate --check` now tries the rewrite and rolls it
  back, so it reports a rewrite that would fail.
- **Reports.** `SendReport` answers `500` when the report could not be stored; it
  used to answer `200`.
- **Registration.** The server answers `500` when the node could not be stored. A
  node that registers over a pre-enrolled or ephemeral entry keeps its forced ring
  and its maintenance.
- **Registration policy.** An existing `AgentId` is always subject to the
  re-registration policy. A registration under the name of a live node is subject to
  the policy of that node: with `deny`, a **reinstalled server** is refused until an
  administrator pre-enrolls its name, opens a window or moves the old node to the
  trash. In `approval` mode the node keeps its identity until the request is
  approved, and the request can be rejected.
- **Git synchronisation.** A commit is settled only once it is fully imported (see
  `doc/dscpull/configuration-repo.md`). An existing checkout is taken as imported at
  the first start: if a commit was skipped by an earlier version, push a new one.
- **Rollout.** Reverting a configuration goes through the gates like any other
  publication. Unfreezing a ring re-evaluates its gate instead of opening it. Only
  failures of the current version freeze a ring, so it can receive a correction.
- **Rings.** A ring that has already been evaluated can be deleted. The deletion is
  refused with `409` while another ring depends on it.
- **Trash.** Purging works for a node that belongs to a deployment window.
- **SQLite indexes.** Six indexes that existed only on SQL Server are added; storing
  a report no longer scans the whole `reports` table.

### Fixes made between rc3 and rc4

- **Everyone signs in again once after this upgrade.** Console sessions are now
  recorded on the server (migration `0004_v2_0_0_user_sessions`). A logout ends the
  session, a password change ends the other sessions of the account, and disabling or
  deleting an account ends them all. API tokens are not affected by a logout or a
  password change.
- **A SAML login is refused when its profile cannot be recorded**, for example when the
  asserted e-mail belongs to another account.
- **An answer of the SAML IdP opens one console session**, within 2 minutes. After that
  the sign-in starts again at the IdP.
- **Deleting a user who owns API tokens works**: the tokens are deleted with the
  account.
- **The login attempt limit changes.** One address may fail 5 times on the same account
  and 20 times in all in 15 minutes, so the typing errors of some users no longer lock
  out the others. A successful login clears only the failures of the same account,
  simultaneous attempts count, and an IPv6 client is counted by its `/64` network.
- **The audit log gives the client address of successful logins**, and records the first
  login of a SAML account.
- **Login requests are limited** to 8 KiB, and the user name to 255 bytes.
- **A registration no longer blocks the open rings.** The arrival of a node, then the
  compilation of its MOF, made every stored gate decision outdated: until the next
  tick of the monitor, the new node and all the open rings were refused, while the
  console showed them open. The gates are now evaluated at the registration, and when
  a node asks for its configuration with an outdated decision.
- **A new node does not close the next rings.** It counts in the progression of its
  ring from its first configuration report, or 24 hours after its registration if it
  never reports. See "What validated means" in `doc/dscpull/rollout.md`.
- **A manual freeze is no longer lost** when it is set while the monitor evaluates the
  ring, even if the ring was unfrozen just before. The same goes for a forced opening
  and an approval.
- **No refusal while the ring is open or ready.** A stored refusal older than the last
  configuration change, a ring without a stored decision and several registrations at
  once are evaluated again before the node gets its answer.
- **Validation follows the last report.** Importing an identical MOF, reverting a version
  or approving a re-registration no longer closes the next rings nor revokes their
  approval while every node is up to date.
- **A force survives a failed evaluation**, and a force or an approval survives the
  maintenance of a node of the ring.
- **Gates fail closed in more cases**: unreadable configuration revision or tags, first
  evaluation of a ring, publication at the same moment as a force or an approval.
- **Dependency cycles.** A dependency is refused when the existing ones cannot be read. A
  cycle that is already in the database closes its rings instead of stopping the server.
- **Gate history.** Openings, closings and automatic freezes are recorded, not only the
  actions of administrators.
- **Trash.** A node is refused when the server cannot read whether it is in the trash,
  and a node in the trash can no longer download modules.
- **Modules.** `ModuleContent` answers `503` when the node of the certificate cannot be
  looked up, instead of sending the module without a check.
- **Node page.** "Show raw data" and the full text of a truncated error work again; the
  Content-Security-Policy blocked their script.

### Fixes made after rc7

- **"Run" on the Scheduler page starts the task in the background.** The page no longer
  waits for the end of a compilation. The button is disabled while the task runs, and
  the same task cannot run twice at once: an automatic run waits for a manual one.
- **A task that fails with a long error no longer stays "running" on SQL Server.** The
  message is shortened to 512 characters in the console, and the full text is in the log.

### Logging (OPT4)

- **`log/slog`**: every `log.Printf` call was migrated to a leveled
  `slog.Debug/Info/Warn/Error` (115 calls across 22 files). The level is chosen
  per line: failures → `error`, refusals/not-found/gated/quarantined/maintenance
  → `warn`, `[DEBUG]`/per-poll init lines → `debug`, else `info`.
- Leveled logging: `log_level` (`debug`/`info`/`warn`/`error`, default `info`) in
  `config.json` gates the output. The per-poll and per-config `GetDscAction`
  lines and the `[GETDSCACTION-ROUTE]`/`[MODULECONTENT]` access lines moved to
  `debug`, so a 5,000-node fleet no longer writes ~5 lines/second at `info`.
- Output format: new `log_format` key (`"text"` (default) or `"json"`) in
  `config.json` selects the line encoding; JSON emits one object per line
  (`time`, `level`, `msg`) for a log collector or SIEM.
- The existing syslog sink still gets every record, now with the explicit slog
  level mapped to the RFC 5424 severity.
- A secret-leak regression test asserts the DSC registration key and an API
  token never appear in captured log output.

### Client-facing error hardening (T8)

- API handlers no longer return raw database, driver or library error text to
  the client: every 500 becomes a generic `Internal error` and every 400 a
  short fixed `Bad request`, with the underlying detail logged via `slog`. Only
  handler-built validation messages (a missing field, an invalid value, a bad
  filter) are still returned to the user.
- `GET /metrics` no longer accepts the token as a `?token=<token>` query
  parameter; the token is read only from the `Authorization: Bearer <token>` (or
  `Token <token>`) header. The query form was removed because it leaked the
  credential into access logs and reverse-proxy logs — point scrapers at the
  header instead.

### Registration and SAML (FN3/FN1/SEC4)

- `registration_validation_mode` defaults to `strict` on a fresh install, `lax`
  on an upgrade.
- New-node quarantine (`quarantine_enabled`) defaults to `1` on a fresh install,
  `0` on an upgrade.
- `saml_allow_mutable_nameid` is stored in `dsc_settings`; a mutable
  NameID format (`emailAddress`, `unspecified`, empty) is accepted only when the
  flag is on, and the first such login is audited.

### One versioned migration runner (FN3)

The schema is now defined once — an ordered migration set with an embedded
SQLite and SQL Server variant (`internal/store/migrations/0001_initial.*`,
`0002_v2_0_0.*`). On start-up the server applies pending migrations inside a
transaction, refuses a modified migration (checksum) and refuses a database
newer than the binary. The manual SQL Server path is `go-dsc-pull migrate`.
All 2.0.0 schema changes live in `0002_v2_0_0`. `go-dsc-pull migrate` also has two
read-only sub-modes for a DBA-driven upgrade: `--check` (a readiness report,
exiting non-zero on a blocker) and `--out <file.sql>` (a deterministic migration
script in the exact order and with the exact checksums the runner would apply).
See "Upgrade by a DBA" in `doc/installation.md`.

### Documentation and assets (FN4)

- `doc/[MS-DSCPM].pdf` is replaced by a link to the official Microsoft page and
  a short summary in `doc/dsc-protocol-spec` (the bundled PDF's redistribution
  terms were not verified).
- The rollout guide, the storage notes and the roadmap were updated; a
  documentation-review pass corrected wrong statements and documented
  previously-undocumented routes.

### Fixes made between rc4 and rc5

- **A node that fails its first apply can try again.** When its failure froze the ring
  automatically, the server also refused the configuration to that node, so neither
  could recover. A node whose last report is a failure of the current version is now
  still served that version. A manual freeze and the global pause still hold every node.
- **A manual approval survives a node that joins or leaves the ring**, as long as the
  approved nodes that remain keep the same configuration. The nodes covered are recorded
  with the approval (migration `0005_v2_0_0_approved_members`). A new version still
  needs its own approval.
- A ring without any node can no longer be approved (`409`).
- **A Git sync no longer undoes an automatic freeze.** Every compiled node was set back to
  `pending_apply`, which cleared its failure and reopened its ring. A MOF that only
  differs by its compilation date is no longer a new version either, so an unrelated
  commit keeps the state of the nodes and the approvals.
- **Error and drift alerts use the current time.** They used the start time of the server:
  an open drift was only reported once, and an error stayed "new" until the next restart.
- **A node is compiled again when its certificate is replaced**, as soon as it presents
  the new one (rotation, new registration or approval), whatever
  `compile_configuration_on_node_registration` is. Its MOF stayed encrypted for the
  previous certificate until the next commit. A MOF with encrypted credentials is then a
  new version: it goes through the gates and a manual ring asks for an approval.
- **Windows scripts.** Uninstalling no longer deletes a SQLite database that is in the
  installation directory: it is first copied to `%ProgramData%\go-dsc-pull`. The install
  and update scripts ask Windows to restart the service after a failure, and an update
  keeps the read access of a service account other than `LocalSystem`.
- On SQL Server, the report of a node without a linked configuration no longer waits for
  its own transaction.
- The gate history of a ring is displayed again.
- **The last active administrator can no longer be deleted, disabled or given another
  role** (`409`), including when two administrators do it to each other at the same time.
  The role that an identity provider sends at a SAML login is still applied as is.

### Fixes made between rc5 and rc6

- **A manual ring no longer asks for an approval when there is nothing to deploy.** When
  every node already runs the current version, the ring opens by itself. A new version
  still needs an approval.
- **The next run of a scheduled task is right.** Reading the scheduler page moved it to
  "now + interval" every second, also for `/metrics`, and wrote to the database each time.
  A manual run no longer moves it either.
- An automatic and a manual run of the same task no longer swap their results in the
  history. A manual Git sync that fails early no longer stays "running".
- A task that crashes is recorded as an error instead of stopping the server.
- The trash is purged on SQLite, including the nodes deleted before this version.

### Fixes made between rc6 and rc7

The rc6 pre-release was built from the commit of rc5: the fixes listed above for rc6 are first
available in rc7.

- **A re-registration is refused when its policy cannot be read.** A database error at that
  moment let the registration continue. The server now answers `500` and changes nothing;
  the node can register again.

### Fixes made after rc7
- **A configuration in use can no longer be deleted under a differently-cased name.**
  The delete check compared the node's configuration name case-sensitively on SQLite,
  while the rest of the server ignores case, so a node linked to `DC01` did not protect
  the stored `dc01` configuration. The check is now case-insensitive and answers `403`
  whenever a node uses the configuration, whatever the case of its name.

## Upgrade notes

The default of a setting differs between a **fresh 2.0.0 install** and an
**upgrade** of an existing database:

| Setting | Fresh install | Upgrade |
|---|---|---|
| `quarantine_enabled` | `1` (on) | `0` (off, until an admin opts in) |
| `registration_validation_mode` | `strict` | `lax` (until switched) |
| `saml_allow_mutable_nameid` | `0` (off) | `1` (on) if an existing SAML binding uses `emailAddress`/`unspecified`/empty NameID |
| `group_deployment_enabled` (master switch) | `0` (off) | `0` (off) |
| Gate defaults (per ring) | `gate_enabled=true`, `promotion_mode=automatic`, `promotion_percent=100`, `failure_tolerance_percent=10`, `empty_dependency=block` | same |
| `observation_minutes` | `0` (no observation window) | `0` |

**Databases created by development builds.** A database created or migrated by a
development build of the 2.0.0 branch before commit `a4c6fe1` must be recreated:
the checksum of migration `0001` changed and the migration is refused. This does
not concern a database coming from a published v1.16.x.

The same applies to a database started once with a build of `main` or of the rc3
branch made before the `v2.0.0-rc3` tag: migration `0003` changed until the tag. Start
again from a copy of the rc2 database. The published rc1 and rc2 are not concerned.

**SQL Server dates.** A development build before commit `664cbf0` could store some
dates with the day and month swapped when the login's `DATEFORMAT` is not `ymd`.
Only days 1 to 12 were affected and no error was raised. Recreate any SQL Server
test database that ran those builds.

**Drift events.** Open drift events are now resolved when a resource is observed
compliant, whatever configuration checksum they were recorded under.

**Deployment status is separate from the last report result (2.0.0-rc3).** The
new migration `0003_v2_0_0_config_apply_state` adds two columns to `agents`:
`config_apply_state` (`applied` / `pending` / `failed` / `unknown`) and
`config_apply_checked_at`. They record whether the node runs the **current
target** configuration, independently of `state`, which keeps holding only the
last report result. The node list, the node page, the dashboard and the CSV export
now show one deployment status per node (up to date, update pending, failed, drift,
quarantined, maintenance, not enrolled, no configuration), with the reason when an
update is pending. See "Deployment status vs. last report result" in
`doc/dscpull/rollout.md`.

**Expected change right after the upgrade.** If the progressive rollout was disabled,
no applied version was stored before this release. The nodes therefore show
**"Update pending" until their next report**, then move to their real status without
any action. A node that was held back by a closed gate or by quarantine also moves
from "compliant" to "Update pending", and stays there until it applies the current
version: its earlier `Success` was about the previous one.

**Users of rc1 and rc2: check quarantine and the global pause.** In these two
versions, any save of the DSC settings page turned quarantine off and lifted the
global rollout pause, without a message. After the upgrade, open the DSC settings
page and the rings overview and check both. From rc3, a setting that is absent from
the request keeps its value.

**Console session limits are checked at start-up.** `web_ui.session_idle_minutes` must
be between 5 and 1440 and `web_ui.session_max_hours` between 1 and 168, and the idle
lifetime cannot exceed the maximum. Otherwise the server refuses to start and names
the setting. An absent setting, or `0`, uses the default (60 minutes, 12 hours).

**MOF checksums are stored at publication (2.0.0-rc3).** The same migration
`0003_v2_0_0_config_apply_state` adds `configuration_model.mof_sha256`. Each MOF's
SHA-256 is computed once when it is published (upload, edit, revert, repository
synchronisation) and stored, so the rollout gate evaluation and the `GetDscAction`
comparison read the stored hash instead of re-reading and re-hashing the blob on
every evaluation and every node poll. This removes a per-node blob read/hash from
the hot path (the `/api/v1/rollout` response the maintainer measured around 300 ms
on 26 nodes / 5 groups). Existing rows are backfilled in Go at startup
(idempotent); a row whose checksum is missing is lazily repaired on first read.
`ConfigurationContent` still hashes the bytes it serves so the header always
matches the body. Downgrade to rc2 is unaffected: it ignores the extra column.

**Minimum supported source version.** You can upgrade to 2.0.0 from **v1.16.0**
or later. To upgrade from an older version, first upgrade to the most recent
v1.16.x release, then to 2.0.0. `go-dsc-pull migrate` (and the server at start-up)
refuses a database whose recorded schema version is older than v1.16.0, with an
explicit "upgrade to the most recent v1.16.x release first" message, and leaves it
untouched.

1. Back up the application folder (or take a snapshot of the machine) **and** the database:
   see [Back up and roll back an update](../installation.md#back-up-and-roll-back-an-update).
2. Run the migrations — automatic on start-up, or `go-dsc-pull migrate` for SQL
   Server.
3. Review your `group_rules` (name-only rules are now inert `both` rules) and
   decide whether to enable `group_deployment_enabled` and
   `quarantine_enabled` (off on an upgrade by default).
4. Confirm `registration_validation_mode` and the `log_level` you want before
   starting.
