# Roadmap

This roadmap describes what go-dsc-pull has delivered so far and what is proposed for the next releases. It reflects the state of the project at **v1.15.1** (December 2026).

> **Status:** the sections marked *Proposed* are suggestions, not commitments. Scope and order may change. Sizes are rough estimates (S: up to about a week, M: two to three weeks, L: a month or more).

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

See the `doc/release_v*.md` notes for the details of each version.

## Next: v1.16 – Close the remaining hardening items (Proposed, size S)

- [ ] Validate `NodeName` and `AgentId` at registration (strict allow-list, with a log-only mode for one release before enforcement) — log-only mode implemented in v1.16; strict enforcement deferred to v1.17
- [ ] Escape every remaining admin table that prints stored text
- [x] Send HTTP security headers (`X-Content-Type-Options`, `X-Frame-Options`, minimal CSP, HSTS over HTTPS)
- [x] Audit node-initiated certificate rotation, and refuse it when client-certificate validation is disabled
- [x] Complete the API token migration (retire the legacy verification path)
- [ ] Cap the number of resources recorded per report for drift detection, and add a retention task for drift events
- [x] Default new installations to approval for ephemeral node re-registration
- [ ] Enable report cleanup in the example configuration

**Release conditions:** run the full build and test suite, exercise enrollment, report upload and rotation on **both SQLite and SQL Server**, and announce every behaviour change in the release note.

## Then: Progressive rollout (Proposed, size L, spread over v1.17 to v1.19)

Goal: do not serve a new configuration to a group of nodes until the group it depends on has applied it successfully. This covers deployment rings (canary, pilot, wide) and dependencies between roles (database before application) with a single mechanism.

### Concept

- **Groups** are sets of nodes defined by tags. Only administrators can define them or change membership; a node can never choose its own group.
- A group declares the groups it **depends on** and a **gate rule**.
- The server evaluates the rule when a node asks for its configuration (`GetDscAction`). If the gate is closed, the node is told there is nothing new to apply.
- A node counts as having applied version V when the checksum it reports matches V and its latest report is a success. Drift status can be required as well.

### Gate rule

A version V is released to group B when, among the **active** nodes of each group B depends on:

- at least **X %** (default 100 %) have applied V successfully,
- for at least the configured **observation time**,
- and the failure rate stays under the configured maximum, otherwise the rollout is frozen.

### Exclusions and safety

- Nodes in the trash and pre-enrolled nodes that have not registered yet are excluded from the count.
- A node can be marked *maintenance* by an administrator (audited).
- A node that stopped reporting **blocks** the gate and raises an alert; it is never skipped silently.
- An administrator can force a gate, with a reason recorded in the audit trail.
- Cycles in the dependency graph are rejected when the graph is saved.
- **Prerequisite: mTLS must be enforced.** The gate relies on node reports, so a node must not be able to report on behalf of another.

### Planned in three steps

| Release | Size | Scope |
| --- | --- | --- |
| v1.17 | L | Groups by tag, dependencies at 100 %, gate state, exclusions and maintenance, audit, follow-up screen |
| v1.18 | M | Minimum percentage, observation time, automatic freeze on failure rate, role dependencies (database before application) |
| v1.19 | M | Waves inside a group (for example 10 %, 50 %, 100 % selected by a stable hash of the node id), dependency graph view, API and Terraform support, notifications |

### Open questions

- When a dependency regresses below its threshold after a gate was opened, should dependants simply stay on their version (default proposal) or be rolled back?
- Should an offline node block the next group by default, or be ignored after a configurable delay?

## Later: Enterprise access (Proposed, size L)

- [ ] Per-node enrollment keys for pre-enrolled nodes (one-time, with expiry)
- [ ] OIDC sign-in (Entra ID, Okta, Keycloak) alongside SAML
- [ ] Read-only and operator roles beyond administrator and user
- [ ] API tokens limited to specific actions
- [ ] Outbound notifications (webhook, e-mail, Teams or Slack) for drift, error spikes and security events

## Later: Operations and compliance (Proposed)

- [ ] Tamper-evident audit trail (hash chain) and signed exports
- [ ] Rotation procedure for the credential-encryption key
- [ ] Documented and scripted backup and restore (database, secrets certificate, configuration)
- [ ] Grafana dashboards for the existing Prometheus metrics
- [ ] Multi-instance operation and a shared rate limiter (high availability)
- [ ] Pre-publication checks for configurations (Pester, MOF validation) in the Git workflow

## Out of scope

- DSC v3, Linux or macOS nodes: they use a different protocol; go-dsc-pull targets the Windows LCM.
- General-purpose orchestration across arbitrary actions and machines: use an orchestration tool next to go-dsc-pull. The server can integrate with it, for example by sending a webhook on drift or by exposing an API-driven inventory.

## How to influence the roadmap

- Open a GitHub issue describing the use case, the size of your fleet and the database you run.
- Report vulnerabilities **privately** as described in [`SECURITY.md`](SECURITY.md) (GitHub Security Advisory), never in a public issue.
