# Release v1.17.0

Date: 2026-12-15

The progressive rollout feature and the strict registration enforcement over
`v1.16.0`. `group_deployment_enabled` (the "deploy by group" master switch) is
**off by default**, so existing fleets see no change until an administrator
enables it. v1.17.0 also completes the SAST/CSP follow-up (the `{{asset}}`
template function no longer returns `template.URL`, the last string-built SQL
statements are fully parameterised, and the vendored client libraries are
excluded from the scanner's scope), and ships the strict registration
validation mode deferred from v1.16.

## API changes

**Additive:**

- `GET/PUT /api/v1/dsc/settings` — the settings payload now includes two new
  fields:
  - `registration_validation_mode` (`"lax"` | `"strict"`, default `"strict"`).
  - `group_deployment_enabled` (boolean, default `false`) — the global
    "deploy by group" master switch.
  - `PUT` rejects a `registration_validation_mode` other than `lax`/`strict`
    with `400`.

**New progressive rollout API** (all under `/api/v1/rollout`):

- `GET /api/v1/rollout` — the tracking overview (enabled flag + per-ring gate,
  policy, progress). Readable by **any authenticated user**.
- `GET /api/v1/rollout/gates/{id}/events` — the gate event history (newest
  first, `limit` query param) for a ring. Readable by any authenticated user.
- `GET /api/v1/rollout/groups/{id}/dependencies` — the upstream dependencies of
  a ring. Readable by any authenticated user.
- `POST /api/v1/rollout/gates/{id}/force` — admin only; **mandatory** non-empty
  `reason`; version-scoped.
- `POST /api/v1/rollout/gates/{id}/freeze` — admin only; mandatory reason.
- `POST /api/v1/rollout/gates/{id}/unfreeze` — admin only; mandatory reason.
- `PUT /api/v1/rollout/groups/{id}/policy` — admin only; updates the ring gate
  policy (`promotion_mode`, `promotion_percent`, `failure_tolerance_percent`,
  `gate_enabled`).
- `POST /api/v1/rollout/groups/{id}/dependencies` — admin only; adds a
  dependency edge (cycle and self-dependency rejected with `400`).
- `DELETE /api/v1/rollout/groups/{id}/dependencies/{depId}` — admin only.

**Security (authorization):** the rollout **tracking** screen and its read
endpoints are accessible to the `user` role; **every mutating** action
(force, freeze, unfreeze, policy, dependency add/remove) is restricted to
admins at both the route (`adminOnly` middleware) and the handler
(`auth.IsAdmin` defense in depth). The tracking screen is linked from the
main navigation, not the Administration sub-menu.

## Changes

### Progressive rollout (deployment rings / gate)

`group_deployment_enabled` (off by default) turns on gated deployment by
group. When enabled, a node's `GetDscAction` is evaluated against its
deployment ring's gate; a closed gate keeps the node on its current
configuration (answering `OK` so the LCM stops pulling) without assigning a
new/updated one. Nodes with no real ring fall into one of two built-in,
non-deletable **virtual** groups:

- **Orphaned** (id `0`): a node that **carries at least one tag** but matches
  no membership rule. It is opened only after every real gated ring and is
  served **last**.
- **Quarantine** (id `-1`): a node with **no tag at all** (R3). A quarantined
  node is **never served** a configuration — the pull answers `OK` with no MOF
  so the LCM stops pulling — until an admin tags it or forces it into a ring
  (with a justification). Quarantine is a membership/serving policy, so it
  applies even when the rollout master switch is off.

- **Groups** are sets of nodes defined by `group_rules`. A rule matches on a
  `tag`/`tag_value` (`match_on=tag`) or on a tag **and** a node-name regex
  (`match_on=both`). A rule based on the node name **only** is **not allowed**
  (R3): the node declares its own `node_name` at registration, so a bare name
  is trustable for nothing. Only administrators define rules or change
  membership; a node never chooses its own group, and cannot self-tag.
- **Landing state at registration** (R3): a freshly-enrolled node carries no
  tag, so it is written to **Quarantine** at registration. It leaves quarantine
  only when an admin adds a tag that matches a rule, or forces it into a ring
  (a non-empty justification/reason is required and audited).
- A group declares **upstream dependencies** (`group_dependencies`, an acyclic
  DAG) and a **gate rule** (`group_rollout_policy`): a version is released to a
  ring when every ring it depends on has reached `promotion_percent` (default
  `100`) of its **validated** nodes. A node counts as valid for version V when
  the checksum it reports matches V **and** its latest report is a success
  (`state == 'Success'`).
- Gate states are `open`, `closed`, `frozen`, `forced_open`, `manual_wait`.
- **Force** is scoped to the current version (`forced_version`): when a ring
  moves to a newer version the force no longer applies and the gate
  re-evaluates automatically. A force requires a non-empty reason and is
  audited + historized.
- **Auto-freeze:** when a ring's own failure ratio exceeds
  `failure_tolerance_percent` (default `10`), the gate freezes and a `high`
  tray alert (`rollout.gate.auto_frozen`) is raised. A **manual** freeze is
  tracked separately (`frozen_manually`) and is only cleared by an explicit
  unfreeze, never by the monitor.
- A ring whose gate is blocked raises a `medium` tray alert
  (`rollout.gate.blocked`); a force raises `rollout.gate.force` (`medium`).
- **Exclusions and safety:** nodes in the trash and pre-enrolled nodes that
  have not registered are excluded from the count; a node can be put in
  *maintenance* by an administrator (audited); a node that stops reporting
  blocks the gate and is surfaced by name (`missing_nodes`), never skipped
  silently.
- **Dependencies** are stored and served; the evaluator opens a ring only once
  every real gated ring is open. Cycle/self edges are rejected on save.
- The gate is evaluated **at pull time** and **periodically** by a
  `rollout_monitor` scheduler task, which is reactively enabled: it re-reads
  `group_deployment_enabled` on each run (no restart needed to activate it).
- New `/metrics` gauges expose the aggregated rollout state (enabled flag and
  number of gates per state).

### Web console: rollout tracking screen

A `/web/admin/rollout` screen (linked from the main navigation) shows the
master-switch state and, per ring, the gate state, applied/validated/total
members, promotion settings, whether it is blocked and by whom, plus the event
history. For an **admin** it exposes the force/freeze/unfreeze, policy editing
and dependency management actions; for a **user** the screen is read-only (the
API refuses the mutating calls regardless). The DOM is built with
`createElement`/`textContent` — no `innerHTML` with user data.

### Security: strict registration validation (roadmap item 1)

`dsc_settings.registration_validation_mode` (default `strict`) turns the
v1.16 log-only validation into enforcement:

- `strict` (default): a registration carrying a **malformed non-empty
  `AgentId`** (not a well-formed GUID) or an **empty/whitespace `NodeName`** is
  **rejected** with `400` and not persisted; no validation audit entry is
  written for a rejected attempt.
- `lax`: the same malformed values are **accepted** after emitting the
  observational `agent.register_validation` audit entry (the v1.16 behavior).
- An empty `AgentId` is still accepted in both modes (only a malformed
  non-empty value is rejected).

### Security: SAST/CSP follow-up

- **`{{asset}}` no longer returns `template.URL`.** The static-asset template
  function now returns a plain auto-escaped `string`, removing the last
  `template.URL` XSS finding on the asset builder (defense in depth with the
  existing strict `Content-Security-Policy`).
- **All remaining string-built SQL statements are fully parameterised.** The
  previous `+NowExpr(driver)` / `db.CURRENT_TIMESTAMP` concatenations are
  replaced by bound parameters. A new `NowValue(driver)` helper keeps the
  driver-specific on-disk timestamp format: SQLite continues to store UTC as
  `"2006-01-02 15:04:05"` (the format the web console parses as UTC), while
  MSSQL binds a `time.Time` (DATETIME2, equivalent to the old `GETUTCDATE()`).
  This preserves the exact on-disk representation so existing rows and
  lexicographic ordering are unaffected, while removing every user-controllable
  value from the query string.
- **XSS in `web/rollout.js`.** The dynamic rendering now builds DOM nodes via
  `createElement`/`textContent` instead of interpolating user-controlled group,
  gate, dependency and event values into `innerHTML`.
- **`actions/checkout` no longer persists Git credentials.** Every checkout step
  in `ci.yml`, `docs.yml` and `release.yml` now explicitly sets
  `persist-credentials: false` instead of relying on the unsafe default.

### Database

The rollout schema is created automatically at startup by
`EnsureRolloutSchema` (idempotent), and the schema files cover the new tables
for fresh installs:

- `agents`: `maintenance`, `maintenance_reason`, `maintenance_since`,
  `served_config_name`, `served_config_checksum`, `applied_config_name`,
  `applied_config_checksum`, `applied_at`.
- `deployment_groups`: `gate_enabled`.
- `dsc_settings`: `registration_validation_mode`, `group_deployment_enabled`.
- New tables `group_dependencies`, `group_rollout_policy`, `group_gate`,
  `group_gate_events` (+ indexes).

`db/migration_v1.17.0.sql` applies all of the above on an existing database
(guarded, re-runnable) and is also the manual upgrade path for an operator who
does not start the application.

### R16 — Quarantine lifecycle hardening

Three changes that tighten the R3 "never served" guarantee and remove a
definitive lock:

- **Tag set/delete refresh the node immediately.** A tag change now recomputes
  and writes `agents.effective_group_id` / `agents.quarantined` right away
  (the same refresh the force path uses), instead of waiting for the rollout
  monitor (which stops when the master switch is off). Adding a tag
  **immediately** lifts a node out of Quarantine; removing the last tag
  **immediately** re-quarantines it. A node released by a tag is also
  recompiled at once (the tag handlers now trigger the async compile). This
  removes the lock on installs that do not use rollout and have no ring, where
  a freshly-enrolled node could previously never leave quarantine (no monitor,
  and no ring to force into).
- **`ConfigurationContent` honours quarantine and the rollout gate.** A
  quarantined node, or a node in a ring whose gate is closed, now gets `403`
  instead of the MOF. Previously the "never served" guarantee only held on
  `GetDscAction`, and a node could download its MOF directly via the content
  URL because the `agent_configurations` link is created at enrollment.
  **Behaviour change:** a direct MOF fetch for a quarantined/gated node now
  returns `403`.
- **A quarantined node is no longer compiled at enrollment.** `register.go`
  only triggers the async compile for a new node if it is not quarantined. A
  genuinely new node has no tag, so it is quarantined — it is compiled when
  the admin tags it (on release). Removes wasted PowerShell work and stops the
  node-declared `node_name` reaching the compiler for a node that is not
  served (R7).

**Known limitation (R16, point 3):** a node that was **pre-enrolled by name**
or that **merges** an ephemeral identity keeps its existing tags (and thus its
ring membership) — `register.go` skips quarantine when the row already exists.
An operator's registration key plus a pre-enrolled `node_name` is therefore
enough to inherit the pre-staged tags/ring. Tracked as a known limitation; a
per-node enrollment key is planned for a future release. See
[Security](doc/dscpull/security.md#deployment-ring-membership-the-node-name-is-not-a-security-boundary-r3).

## Upgrade

The upgrade is **non-destructive** and **additive**: no existing column,
table, index or constraint is dropped or renamed, and the new schema is created
idempotently (guarded, so each step can be re-run safely). There are two ways to
land it, and choosing one is enough:

1. **Start the new application** — on first run the program applies every
   addition automatically (`EnsureAgentSchema`, `EnsureDscSettingsSchema` and
   `EnsureRolloutSchema`), so no manual step is needed for a normal rollout.
   The stored `db_version` is stamped to `1.17.0` so you can confirm the upgrade
   landed.
2. **Manual migration on MSSQL (no application start)** — apply
   `db/migration_v1.17.0.sql` to the SQL Server database **before** (or without)
   starting the new binary, e.g. with `sqlcmd`:

   ```powershell
   sqlcmd -S <server> -d <database> -U <user> -P <password> -i db\migration_v1.17.0.sql
   ```

   The script is **MSSQL-specific** (it uses `NVARCHAR`/`DATETIME2`/`BIT` and
   `INFORMATION_SCHEMA` / `sysobjects` guards) and is written to be **re-runnable**:
   each `ALTER`/`CREATE` is guarded so re-applying it is a no-op. After it runs,
   confirm the stored version:

   ```sql
   SELECT db_version FROM dsc_infra_info WHERE id = 1;
   ```

   > For **SQLite** there is no manual migration file: the schema is recreated
   > automatically at startup, so starting the new binary (option 1) is the
   > supported upgrade path. The manual script is only for SQL Server.

### New tables (v1.17.0)

- **`group_dependencies`** — acyclic dependency edges between deployment rings
  (`group_id` → `depends_on_group_id`), with a unique constraint on the pair, a
  `created_at` timestamp, foreign keys to `deployment_groups` and an index on
  `group_id`.
- **`group_rollout_policy`** — per-ring gate policy: `gate_enabled`,
  `promotion_mode`, `promotion_percent`, `failure_tolerance_percent`,
  `observation_minutes`, `empty_dependency` (how an empty upstream ring is
  treated) and `updated_at`, keyed by `group_id`.
- **`group_gate`** — the **materialized** gate state per ring: `state`,
  `version`, `percent`, `applied_members`/`validated_members`/`total_members`,
  `blocking_group_id`/`blocking_reason`, `missing_nodes`, the `forced_version`/
  `forced_by`/`forced_reason`/`forced_at` force fields, `frozen_manually` and
  `updated_at`, keyed by `group_id`.
- **`group_gate_events`** — append-only gate event history (`action`, `reason`,
  `actor`, `version`, `percent`, `created_at`) with an index on
  `(group_id, created_at)`.

The rollout also adds columns to existing tables (see the Database section):
`agents` (`maintenance*`, `served_config_*`, `applied_config_*`, `applied_at`),
`deployment_groups` (`gate_enabled`) and `dsc_settings`
(`registration_validation_mode`, `group_deployment_enabled`).

## Impacted files

- `main.go`, `main_tasks.go`
- `build/version.json`, `db/schema_sqlite.sql`, `db/schema_mssql.sql`,
  `db/migration_v1.17.0.sql`
- `handlers/rollout_api.go`, `handlers/rollout_api_test.go` (new),
  `handlers/getdscaction_node.go`, `handlers/sendreport.go`,
  `handlers/register.go`, `handlers/dsc_settings_api.go`,
  `handlers/user_api.go`, `handlers/configuration_content.go`,
  `handlers/agent_tags_api.go`, `handlers/agent_tags_api_test.go`,
  `handlers/configuration_content_test.go`, `handlers/register_test.go`
- `internal/db/rollout.go`, `internal/db/rollout_schema_ensure.go`,
  `internal/db/membership_cache.go`,
  `internal/db/rollout_test.go`, `internal/db/nowvalue.go`,
  `internal/db/nowvalue_test.go` (new), `internal/db/dsc_settings.go`,
  `internal/db/configuration_repo_settings.go`, `internal/db/api_token.go`,
  `internal/db/agent_trash.go`, `internal/db/db.go`,
  `internal/db/scheduler_history.go`, `internal/db/release_check_state.go`,
  `internal/db/error_groups.go`, `internal/db/drift.go`,
  `internal/db/report_cleanup.go`, `internal/db/initdb.go`
- `internal/routes/web_routes.go`, `internal/staticassets/staticassets.go`
- `web/rollout.js` (new), `templates/rollout.tmpl` (new)
- `.github/workflows/ci.yml`, `.github/workflows/docs.yml`,
  `.github/workflows/release.yml`
- Docs: `ROADMAP.md`, `doc/APIv1.md`, `doc/Audit.md`,
  `doc/Configuration.md`, `doc/release_v1.17.0.md` (new)
