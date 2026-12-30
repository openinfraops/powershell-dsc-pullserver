# Roadmap

This roadmap describes what go-dsc-pull has delivered so far and what is proposed for the next releases. It reflects the state of the project at **v2.0.2**. The [milestones](https://github.com/openinfraops/powershell-dsc-pullserver/milestones) give the detail of each version, and they can move.

> **Status:** the 2.x roadmap below lists versions whose scope was decided together. Each item is **additive** and, where relevant, off or neutral by default, so it does not change how existing nodes are classified or released (see the 2.0.0 stability contract).

## Principles

- **Pull model for Windows.** go-dsc-pull targets the Windows Local Configuration Manager (PowerShell DSC v2, MOF-based). Each node keeps itself compliant between runs, and the server decides what a node receives.
- **Security by default.** Node identity relies on certificates and mTLS, secrets are encrypted, and every administrative change is audited.
- **Operable.** Metrics, syslog, an API, a Terraform/OpenTofu provider and a Zabbix template are first-class, so that the server fits into existing operations.

## Delivered

| Period | Versions | Highlights |
| --- | --- | --- |
| February 2026 | v0.0 to v1.1 | Web console, administrator and user roles, SAML sign-in |
| 19 November to 2 December | v1.4 to v1.11 | Pre-enrollment and per-node compilation, node trash and purge, server-side pagination, configuration diff and rollback, bulk actions, certificate rotation, re-registration policy, per-node secret encryption, append-only audit trail, syslog forwarding, grouped error reports |
| 7 to 12 December | v1.12 to v1.15.1 | Security hardening release series: mTLS enabled by default, indexed API tokens, SAML accounts bound to the identity provider, CSRF protection, encrypted repository credentials, protected installation tree, configuration drift detection, `govulncheck` in CI, pinned CI actions |
| 13 December | v1.16.0 | Hardening release: HTTP security headers on every response, offline-vendored client libraries, content-hash immutable asset caching, log-line injection fixes and SAST cleanup, audit for user/SAML/certificate-rotation operations, drift hardening (per-report resource cap + drift-event retention), legacy API-token path retired, full MS-DSCPM protocol mapped into the docs |
| 15 December | v1.17.0 | Progressive rollout step 1 (deployment rings + gate, force/freeze, dependencies, orphan last ring, rollout screen), strict registration validation, SAST/CSP follow-up (`{{asset}}` auto-escaped, all SQL fully parameterised, `persist-credentials: false` on checkout) |
| 27 December | v2.0.0 | Major release: fail-closed serving paths (quarantine/gate/registration), canonical `AgentId` and safe node names, one versioned migration runner with embedded SQL, progressive rollout step 2 (transitive gate dependencies, observation window), matching-priority visibility, SQLite WAL + indexes + single-read poll path, leveled logging, dialect interface, documentation/release-note pass |
| 29 December | v2.0.1 (not published, included in v2.0.2) | Fixes for 2.0.0, mostly in the deployment rings, the modules and the SAML sign-in; stop of a running synchronisation; `internal_dsc_id`, an identifier of a node that never changes; option to release the rings from the console only; the list of the configurations no longer returns the MOFs |
| 30 December | v2.0.2 | Pre-enrolment (a name that is already used is refused, MOF compiled for the certificate at the registration, node in the trash), new certificate while a ring is closed, global pause, cost of the rollout monitor on a large fleet, `/health` in `503`, SQL Server with a French login, tests of the whole DSC protocol |

See the `doc/releases/release_v*.md` notes for the details of each version.

## v2.0.0

Release candidates are published as GitHub pre-releases. The known issues are listed in the
[release note](doc/releases/release_v2.0.0.md#known-issues); most of them were corrected in
[2.0.1](doc/releases/release_v2.0.1.md). The following items are complete:

- [x] **Fail-closed serving paths** — quarantine/gate checks and registration
  validation are enforced fail-closed (a DB error on a serving path is a 5xx,
  never a silent success). New-node quarantine and strict registration are the
  secure-by-default on a fresh install; an upgrade keeps the previous behaviour.
- [x] **Canonical `AgentId` and safe node names** — identity is normalized
  (lower-case, dashed) and a node name or configuration name is validated against
  a safe charset before it is used as a filesystem path or passed to the compiler.
- [x] **One versioned migration runner** — a single ordered migration set with
  embedded SQLite/SQL Server variants replaces the three-way schema definition
  (schema + 18 manual scripts + 9 start-up `ensure` functions). Schema 2.0.0
  changes live in one migration.
- [x] **Progressive rollout — step 2** — transitive gate dependencies (a ring
  opens only when each upstream ring is validated **and** its own gate is not
  blocked) and the observation window; matching priority is visible and overlaps
  surfaced.
- [x] **Performance** — SQLite opened in WAL mode with a sane pool, the per-poll
  node read consolidated to two queries, hot-path indexes, leveled logging (the
  per-poll debug lines are opt-in), and the `mysql`/`postgres` dead driver
  branches removed behind a `Dialect` interface.
- [x] **Release and documentation** — version bumped to 2.0.0, breaking changes
  documented at the top of the release note, the MS-DSCPM PDF replaced by a link
  to the official page, and the roadmap / rollout / storage docs updated.

The 2.0.0 work items are complete:

- [x] **T1 — Fix four false documentation statements** (the storage, security,
  registration and register-agent documents plus `ROADMAP.md`).
- [x] **T2 — Complete the release note** (`doc/releases/release_v2.0.0.md`,
  upgrade notes).
- [x] **T3 — `migrate --out` / `migrate --check`** for DBA-driven upgrades.
- [x] **T4 — Apply dependency updates** on the release branch.
- [x] **T7 — Release candidates and version progression** (`rc1` → `rc2` →
  `2.0.0`).
- [x] **T8 — Stop returning raw error text to clients** (hardening).
- [x] **Acceptance run** — real Windows nodes, SAML sign-in and the upgrade of a v1.16.0
  database, checked on a real server; CI green.

## Delivered in v1.17.0

The v1.17.0 items are delivered (see the Delivered table). The release carried
the first step of the progressive rollout, the strict registration enforcement
deferred from v1.16, and the SAST/CSP follow-up:

- [x] **Strict registration validation** — `registration_validation_mode`
  (default `strict`) rejects a malformed `AgentId` and an empty/whitespace
  `NodeName` at registration; `lax` keeps the previous accept-and-mark-unsafe behavior.
- [x] **Progressive rollout — step 1** (see *Progressive rollout* below): groups
  defined by tags, dependencies, gate state, exclusions and maintenance, audit
  of gate decisions, follow-up screen.
- [x] **SAST/CSP hardening follow-up** — the `{{asset}}` template function
  returns an auto-escaped string instead of `template.URL`, removing the last
  `template.URL` XSS finding on the static-asset builder (defense in depth with
  the existing strict `Content-Security-Policy`).

> **Scope note.** Delivering the rollout pulled forward part of the plan that
> remain in the 2.x line: `promotion_percent`, `observation_minutes`,
> `failure_tolerance_percent` and the automatic freeze on a failure ratio are
> already in v1.17.0. What is left for the 2.x line is the role-oriented
> dependency model and the rest of the rollout roadmap — see the [2.x
> roadmap](#roadmap-the-2x-line-and-beyond).

### Release conditions

Run the full build and test suite, exercise enrollment, report upload and
rotation on **both SQLite and SQL Server**, and announce every behaviour change
in the release note.

## Progressive rollout (delivered in v1.17.0 and v2.0.0)

The progressive rollout — shipped in two steps across **v1.17.0** and
**v2.0.0** — is **delivered**. For the operator guide see
[`doc/dscpull/rollout.md`](doc/dscpull/rollout.md). In short:

- **Groups** are sets of nodes defined by tags. Membership is decided by
  `group_rules` that match on a tag (`tag`) or a tag AND a node-name regex
  (`both`). A rule based on the node name **only** is **not** allowed (R3): the
  node declares its own name at registration, so a bare name is trustable for
  nothing. Only administrators can define rules or change membership; a node can
  never choose its own group and cannot self-tag. A node with **no tag** lands in
  the built-in **Quarantine** ring (never served a configuration) until an admin
  tags it or forces it into a ring with a justification.
- A group declares the groups it **depends on** and a **gate rule**.
- The server evaluates the rule when a node asks for its configuration
  (`GetDscAction`). If the gate is closed, the node is told there is nothing new
  to apply.
- A node counts as having applied version V when the checksum it reports matches
  V and its latest report is a success. Drift status can be required as well.

### Gate rule

A version V is released to group B when, among the **active** nodes of each group
B depends on:

- at least **X %** (default 100 %) have applied V successfully,
- for at least the configured **observation time**,
- and the failure rate stays under the configured maximum, otherwise the rollout
  is frozen.

### Exclusions and safety

- Nodes in the trash and pre-enrolled nodes that have not registered yet are
  excluded from the count.
- A node can be marked *maintenance* by an administrator (audited).
- A node that stopped reporting **blocks** the gate and raises an alert; it is
  never skipped silently.
- An administrator can force a gate, with a reason recorded in the audit trail.
- Cycles in the dependency graph are rejected when the graph is saved.
- **Prerequisite: mTLS must be enforced.** The gate relies on node reports, so a
  node must not be able to report on behalf of another.

### How it was delivered

| Release | Scope | Status |
| --- | --- | --- |
| v1.17.0 | Groups by tag, gate state, dependencies, exclusions and maintenance, audit, follow-up screen; **plus** configurable `promotion_percent`, observation time and automatic freeze on failure rate | Delivered |
| v2.0.0 | Transitive gate dependencies (a dependency is satisfied only when it is validated **and** its own gate is not blocked) and the observation window; matching-priority visibility and overlap surfacing | Delivered |

## Roadmap: the 2.x line and beyond

The versions below were scoped together. Each item is **additive** and, where
relevant, off or neutral by default, so it does not change how existing nodes are
classified or released (see the 2.0.0 stability contract).

### 2.0.x — Fixes

These versions correct what the 2.0 line already does. A small addition can come with them.

- **[2.0.3](https://github.com/openinfraops/powershell-dsc-pullserver/milestone/7)** — Accounts and tokens: users change their own password, a security
  policy in the console, and a lifetime for the API tokens. Fixes of the PowerShell module, of some
  error codes and of the audit.
- **[2.0.4](https://github.com/openinfraops/powershell-dsc-pullserver/milestone/8)** — Deployment rings: nodes with several configurations, empty rings, new
  nodes that close the next rings, and a console that shows the state that the nodes get.
- **[2.0.5](https://github.com/openinfraops/powershell-dsc-pullserver/milestone/9)** — Operations: HTTPS certificates reloaded without a restart, maintenance
  of several nodes at once, cleaning of the old drift states.
- **[2.0.6](https://github.com/openinfraops/powershell-dsc-pullserver/milestone/10)** — Compilation: a choice for what a partial compilation publishes, and the
  end of the MOFs that nobody uses.

### 2.1 — Agent, roles and preparation for several instances

- [ ] Windows agent `dsc-agent`, first version (unsigned).
- [ ] Roles: **viewer**, **operator**, **auditor**, **administrator**. The operator
  publishes modules and MOFs, releases nodes from quarantine and approves
  re-registrations.
- [ ] Preparation for load balancing: a worker role option and module
  synchronisation.
- [ ] Readable revision labels and per-node history.
- [ ] Rollout: approvals that are not cancelled too easily, a minimum number of validated
  nodes per ring, an alert on the nodes left behind, and a new sign-in before a ring is released.
- [ ] Operations: scheduler changes without a restart and a clean stop, retention of the
  histories, logs and settings for a least-privilege install.

### 2.2 — Identity providers and web load balancing

- [ ] OpenID Connect sign-in (Entra ID, Okta, Keycloak) and LDAP / LDAPS sign-in,
  alongside SAML.
- [ ] Vault connector.
- [ ] Worker lease and task queue; web load balancing.
- [ ] Explanation of errors by an AI service (optional).

### 2.3 — Worker load balancing

- [ ] Several workers sharing the task queue.

### 2.4 — Advanced agent

- [ ] Reboot windows, repairs, signed updates and signed MOFs.

### 3.0 — DSC v3

- [ ] DSC v3 support. It is not part of 2.x.

### Later, not scheduled

- Outbound webhooks for alerts, with signed payloads and retries.
- Change freeze (maintenance window for configuration updates).
- Per-node enrollment key; pool tokens for ephemeral nodes.
- Incremental compilation: compile only the nodes whose source files changed.
- Hash-chained audit log; key rotation procedures.
- Backup and restore.
- Waves inside a ring; pre-publication checks on configuration changes.
- Grafana dashboards.

### Terraform / OpenTofu provider

The [provider](https://github.com/openinfraops/terraform-provider-dscpull) is in development in its
own repository. It has no release yet: see [Integrations](doc/Integrations.md).

## Out of scope

- Linux and macOS nodes using the legacy DSC pull protocol (go-dsc-pull targets the Windows LCM until 3.0).

## How to influence the roadmap

- Open a GitHub issue describing the use case, the size of your fleet and the database you run.
- Report vulnerabilities **privately** as described in [`SECURITY.md`](SECURITY.md) (GitHub Security Advisory), never in a public issue.
