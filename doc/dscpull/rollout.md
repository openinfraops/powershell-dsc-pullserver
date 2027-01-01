# Progressive rollout: groups, gates and quarantine

This page explains how the server decides **which node receives a new configuration, and when**. It is the operator guide for deployment rings, gates, dependencies, quarantine, and the controls an administrator has over them. It describes the behaviour of the **2.0.1** release.

> The known issues of this version are in the [release note](../releases/release_v2.0.1.md#known-issues).
> Read them before you rely on the gates.

## 1. What it does

Without the rollout, every node receives a new configuration as soon as it is compiled. With the rollout, the server still compiles everything at once, but it **serves** each node's configuration only when that node's *ring* is allowed to receive it.

![Three rings: dev and rec are open, prod waits for the last node of rec](../img/diagrams/deployment-rings.png)

The checks made at each request are in [§7](#7-how-the-decision-reaches-the-node).

Two ideas are independent and should not be confused:

| Idea | Question it answers | Switch |
| --- | --- | --- |
| **Quarantine** | Is this node trusted enough to receive anything? | `quarantine_enabled`: **on for a new install**, **off on an upgrade** (see §3) |
| **Rollout gates** | Is it this ring's turn to receive the new version? | `group_deployment_enabled` (off by default) |

## 2. Groups (rings)

A **group** is a deployment ring such as `dev`, `rec`, `val`, `prod`. A node belongs to **exactly one** effective group.

- `position` orders the groups for the UI and for rule evaluation (lower first).
- Membership is decided, in this order:
  1. a **forced assignment** by an administrator (always wins; needs a written reason);
  2. otherwise the first enabled **rule** that matches, ordered by group position, then rule priority;
  3. otherwise the node is **Orphaned** (it has at least one tag) or **Quarantined** (it has no tag).

> **Matching priority.** When rules of several rings match, the node goes to the
> ring with the lowest `position` (0 is the highest matching priority), then the
> lowest rule `priority`, then the lowest rule `id`. This matching priority is
> **unrelated to the release order**, which comes only from the dependencies
> between rings (§5). Adding a tag that would create an overlap is refused unless
> confirmed; the **Overlaps** view (`GET /api/v1/groups/overlaps`, admin) lists
> rings whose winner is upstream of another matched ring.

### Membership rules

A rule has `match_on`, `tag_key`, `tag_value`, `name_pattern`, `priority` and `enabled`.

| `match_on` | Matches when | Allowed |
| --- | --- | --- |
| `tag` | the node carries the tag (`tag_key`, optionally `tag_value`) | yes |
| `both` | the node carries the tag **and** its name matches the regex `name_pattern` | yes |
| `name` | (node name only) | **no**: refused on save, and never matches |

**Why not the node name alone?** The node declares its own name at registration, so a name is trustable for nothing. Tags can be set only by an administrator (UI, API, pre-enrollment); a node cannot tag itself. On upgrade, existing `name` rules are converted to `both`; their name pattern is kept but they **match nothing until a tag key is added** (they are inert).

### Orphaned and Quarantine (built-in groups)

| Group | id | Who is in it | What it receives |
| --- | --- | --- | --- |
| **Orphaned** | `0` | node with at least one tag, but no rule matches | served **last**, after every real ring is open |
| **Quarantine** | `-1` | node with **no tag at all** (and no forced assignment) | **nothing**: the server answers "OK" with no configuration |

Both are virtual (not stored in `deployment_groups`), cannot be edited or deleted, and cannot be part of a dependency.

## 3. Quarantine

A node that has presented the registration key but has not been classified by an administrator must not receive a configuration. It is kept in **Quarantine** until an administrator takes responsibility for it.

- `quarantine_enabled` (stored in `dsc_settings`, `GET/PUT /api/v1/dsc/settings`) controls the policy: it is **on for a new install** and **off on an upgrade** (a database that already holds agents keeps the pre-2.0.0 behaviour until an administrator turns it on). It applies **whether or not** the rollout master switch is on: quarantine is a membership/serving policy, not a rollout-gate policy. Since 2.0.0 it is exposed as a switch in the console DSC settings page ("Deployment group management" tab); enabling it on a fleet that has tagless nodes still requires confirming the count that would be quarantined (`quarantine_confirm_count`).
- A **new node** is quarantined at registration when the switch is on (a brand-new node carries no tag).
- A node already enrolled is quarantined as soon as the switch is turned on **if it has no tag**.
- A quarantined node's `GetDscAction` is answered "OK" without a configuration, and its `ConfigurationContent` and `ModuleContent` requests are refused with `403`. A quarantined node is **not compiled** at enrollment; it is compiled when it is released.

**To release a node**, an administrator does one of:

1. adds **any tag** (UI, `PUT /api/v1/agents/{id}/tags`). The node becomes Orphaned, or joins a ring if a rule matches the tag; the change takes effect immediately and the node is compiled at once;
2. **forces** the node into a ring: `PUT /api/v1/agents/{id}/group` with a `group_id` and a non-empty `reason` (audited).

Removing a node's **last tag** puts it back in quarantine immediately. It keeps the configuration it already runs but receives no updates.

> **Known limitation.** A node that was **pre-enrolled by name**, or that **merges** an ephemeral identity, keeps its existing tags and therefore skips quarantine. Anyone holding the registration key and a pre-enrolled name can inherit that ring. A per-node enrollment key (planned) closes this.

> **Resolved in 2.0.0.** `ModuleContent` now applies the same quarantine and gate
> check as `ConfigurationContent` (a quarantined or gated node is refused with
> `403`). The bulk tag endpoint (`PUT /api/v1/agents/bulk/tags`) now refreshes
> the quarantine/membership state, so a node tagged in bulk no longer stays stuck
> in quarantine.

## 4. Gates

A ring's **gate** says whether the ring may receive the current configuration. It is evaluated by a background task (the *rollout monitor*) and stored; a node's pull reads the stored decision.

### Gate states

| State | Meaning | Served? |
| --- | --- | --- |
| `open` | all conditions met (or gate disabled) | yes |
| `closed` | blocked by a dependency that has not reached the threshold, or by an empty upstream ring | no |
| `manual_wait` | dependencies are fine but the ring requires manual promotion | no |
| `frozen` | frozen manually, or automatically because too many of its own nodes fail | no; after an automatic freeze, a node that failed on the current version may still try it again |
| `forced_open` | an administrator forced it open for the current version | yes |
| `paused` | global pause is on | no |
| `error` | the decision could not be computed or is not fresh enough | no (**fails closed**) |

### Policy of a ring

Set with `PUT /api/v1/rollout/groups/{id}/policy`.

| Field | Default | Meaning |
| --- | --- | --- |
| `gate_enabled` | `true` | When `false` the ring runs open, like before the rollout. A manual freeze and the global pause still stop it (2.0.1). |
| `promotion_mode` | `automatic` | `manual` keeps the gate in `manual_wait` until an administrator approves, when there is something to deploy. |
| `promotion_percent` | `100` | Minimum share of **validated** nodes in each upstream ring before this ring opens. |
| `failure_tolerance_percent` | `10` | If more than this share of the ring's **own** nodes report failure, the ring auto-freezes. |
| `observation_minutes` | `0` | Time the ring is observed before it is released. Only the API sets it, the console does not show it yet ([#43](https://github.com/openinfraops/powershell-dsc-pullserver/issues/43)). |
| `empty_dependency` | `block` | `block`: an upstream ring with no active member closes this ring. `open`: ignore an empty upstream ring. |

> **Console control (2.0.0).** `empty_dependency` is editable in the ring detail
> policy panel ("If the upstream ring has no active node"). The default `block`
> (recommended) protects against a rule typo; switching to `open` asks for a
> confirmation because a version can then reach the ring with no upstream
> validation. The gate reason for an empty-upstream block links to that control.

> **Resolved in 2.0.0.** `observation_minutes` is now enforced: a ring stays
> closed until it has been observed (validated at `promotion_percent`) for at
> least its configured window. The window is resolved by the rollout monitor
> (default interval ~1 minute), not synchronously on every pull.

### What "validated" means

A node counts as **validated** when the checksum of the configuration it reports as applied equals the **current checksum of its own configuration**, and its latest configuration report is a success. Importing an identical MOF, reverting a version that the node had not taken yet, or approving a re-registration does not end that validation. Nodes in the trash or in *maintenance* are excluded from the count (numerator and denominator), so a ring never waits for a node that is deliberately frozen or gone. A node that stops reporting is **not skipped**: it keeps the ring blocked and is named in the reason of the gate. The `missing_nodes` field of the API stays empty for now ([#43](https://github.com/openinfraops/powershell-dsc-pullserver/issues/43)).

**Who counts as a member.** Only **enrolled** nodes count in the numerator and the denominator. A node is enrolled when it is **not** pre-enrolled: a pre-enrolled node (state `waiting_for_registration`, the `TEMP-*` identity, or the legacy `pending_enroll`) has never registered and therefore never reports, so it must not lower the promotion ratio or keep a downstream ring closed. Pre-enrolled members are surfaced separately in the ring list and detail as **"N pre-enrolled (not counted)"** (`progress.not_enrolled` / `not_enrolled_names`, the names admin only) and are never part of `missing_nodes` or of a blocking reason's `awaiting` list. A node in `pending_reregistration` **was** enrolled before and still counts (blocking is the safe side). Pre-enrolled nodes are also not pinned by a version-scoped deployment window: one that enrols during an open roll joins the **next** version, like any node added mid-roll. Serving rules are unchanged — a pre-enrolled node still receives nothing until it registers; this only changes the progression maths.

**Newly registered nodes (2.0.0-rc4).** A node that has just registered counts from its **first configuration report**, success or failure. Until then it is shown as **"N awaiting first report"** (`progress.awaiting_first_report` / `awaiting_first_report_names`, the names admin only), so its arrival does not close the rings that follow. This lasts **24 hours at most**: after that, a node that never reported counts like any other, blocks the next rings and is named in the reason. A ring that holds only new nodes has validated nothing and blocks the rings that depend on it, even with `empty_dependency = open`.

> With several new nodes in a ring, the first one that succeeds can be enough to reach `promotion_percent`. Use `observation_minutes` or `promotion_mode = manual` on the next ring when you want to wait for more of them.

### One configuration per node

**The rings follow only one configuration per node.** When a node is linked to several, only the
first one in alphabetical order counts ([#37](https://github.com/openinfraops/powershell-dsc-pullserver/issues/37)):

- a new version of another one reaches every open ring at once, without any validation upstream;
- a node that reports the checksum of another one is never validated, and blocks the next rings.

A closed ring still holds back all the configurations of its nodes. Before you turn the rings on,
check that this query on the database returns no node:

```sql
SELECT agent_id, COUNT(*) FROM agent_configurations
GROUP BY agent_id HAVING COUNT(*) > 1;
```

### Deployment status vs. last report result (2.0.0-rc3)

`agents.state` carries only the **last report result** (`Success` / `Failure` and the
lifecycle values). It does **not** say whether the node runs the current target
configuration. Since 2.0.0-rc3 a second, independent column carries that:

- `agents.config_apply_state` — `applied` | `pending` | `failed` | `unknown`.
  - `applied`: the last report that carried MOF metadata reported the **target**
    checksum and was a `Success`.
  - `pending`: a target exists but the node has not yet reported it applied —
    not served, served-but-not-applied, still on the previous version, **or held
    behind a closed gate / quarantine**. This is the key point: a node held back
    by a gate keeps reporting with its **old** MOF, and a `Success` for that old
    MOF does **not** move the node to `applied` (it stays `pending`).
  - `failed`: the last report for the **target** checksum was a `Failure`.
  - `unknown`: no configuration is linked, or the node never reported a checksum
    (e.g. not enrolled yet).
- `agents.config_apply_checked_at` — timestamp of the last transition (shown as
  "pending since").

#### Status shown in the console

The node list, the node page, the dashboard and the CSV export show a **deployment
status** computed from these columns, the gate of the ring and the node itself. A
node has exactly one status: the **first** line of this table that applies.

| Order | Status | API value | When |
| --- | --- | --- | --- |
| 1 | Not enrolled | `not_enrolled` | the node was pre-enrolled and has never registered |
| 2 | Maintenance | `maintenance` | maintenance is on for the node |
| 3 | Quarantined | `quarantined` | the node is quarantined and quarantine is enabled |
| 4 | No configuration | `unknown` | no published configuration matches the node |
| 5 | Update pending | `pending` | the applied version is not the target version |
| 6 | Failed | `failed` | the target version is applied and the last report is not a success |
| 7 | Drift | `drift` | the target version is applied and a drift event is open for it |
| 8 | Up to date | `up_to_date` | none of the above |

"Update pending" always comes with a reason, again the first that applies:

| Reason | Meaning |
| --- | --- |
| `Rollout paused for all rings` | the global pause is on |
| `Waiting for manual approval` | the ring is ready and an administrator must approve it |
| `Ring frozen` | the ring was frozen |
| `Gate closed: <cause>` | the gate of the ring is closed; the cause names the upstream ring |
| `Silent node: no contact for N h` | the node has not contacted the server for more than 4 hours |
| `Served, application not confirmed` | the node received the version but has not reported it applied |
| `Available, not pulled yet` | nothing blocks the node; it takes the version at its next pull |

The first four reasons only exist when the progressive rollout is enabled.

"Last report" is shown next to the status and keeps its own result. A node can
therefore be "Update pending" with a last report in `Success`: the report is about
the previous version.

`config_apply_state` is recorded whether or not the global rollout switch is on,
and is derived in Go (no SHA-256 in SQL); migration `0003` adds the columns and a
startup backfill fills them from the stored `applied_config_checksum`.

Prior to 2.0.0-rc3 a held-back node's `pending_apply` state was overwritten by
its first `Success` report, so the dashboard counted it as OK although the latest
target was never applied. That bug is fixed by this change; `state` is still
written for backward compatibility, but compliance no longer depends on it.

## 5. Dependencies

A ring can depend on one or more upstream rings (`POST /api/v1/rollout/groups/{id}/dependencies`, body `{"depends_on_group_id": N}`). The graph must be acyclic (cycles and self-dependencies are refused) and only real rings can take part (not Orphaned or Quarantine).

A ring opens when **every** ring it depends on both:
- has reached `promotion_percent` of validated nodes, **and**
- is itself open (its own gate is not blocked).

In other words dependencies are **transitive**: `prod` does not open until each ring it depends on has released. A dependency whose own gate is blocked (for example `dev` auto-froze on failures, or is `manual_wait`) keeps `prod` closed too.

Example: `prod` depends on `val`, `val` on `rec`, `rec` on `dev`.

```
dev ──► rec ──► val ──► prod
```

**Empty rings.** If `rec` or `val` has no active, **enrolled** node at all, `prod` is closed by default (`empty_dependency = block`) with the reason `blocked by empty group "val": no active member`. When the ring holds only pre-enrolled nodes, the reason instead reads `blocked by empty group "val": no enrolled node (N pre-enrolled)` so it is not mistaken for a rule typo (nothing is validated yet — that is the intended meaning of an empty dependency). This protects against a typo in a rule releasing the version unseen. Use `open` only if an empty ring is a normal situation.

**Orphaned** nodes are served last: their ring opens only once every real gated ring is open.

**What the rings page shows (2.0.3).** The state and the reason are the decision that a node of the ring
gets now, also when the monitor is stopped, the gate is disabled or the deployment is paused. **To be
evaluated** means that the configuration just changed: the next request of a node, or the monitor,
settles it. While "deploy by group" is off, no gate is applied and the page shows **Not used**.

## 6. Controls

| Control | Scope | How | Effect | Audit action |
| --- | --- | --- | --- | --- |
| **Force open** | one ring, **current version only** | `POST /api/v1/rollout/gates/{id}/force`, reason required | the ring is served now; the force expires when the ring moves to a newer version, or when a node that was not pre-enrolled joins or leaves the ring. Answers `409` if a configuration is published at the same moment | `rollout.gate.force` |
| **Freeze / unfreeze** | one ring | `POST .../freeze`, `POST .../unfreeze` | the ring is held until explicitly unfrozen; the monitor never clears a manual freeze. Unfreezing re-evaluates the gate: the ring opens only if its conditions are met | `rollout.gate.manual_freeze`, `rollout.gate.unfreeze` |
| **Global pause** | all rings and Orphaned | `PUT /api/v1/rollout/pause` with `{"paused": true}` | stops everything cleanly without opening any gate. Only this route, or the button of the console, ends the pause: saving the DSC settings no longer does (2.0.2) | `rollout.pause`, `rollout.resume` |
| **Maintenance** | one node | `PUT /api/v1/agents/{id}/maintenance` with `{"maintenance": true, "reason": "..."}` | the node is told that nothing changed, so it keeps what it has, and it is excluded from gate counts. When it asks for its MOF, it gets the version that it runs, never a new one (2.0.1); see [Maintenance of a node](../webui/nodes.md#maintenance-of-a-node) | `agent.maintenance.enter`, `.exit` |
| **Force assignment** | one node | `PUT /api/v1/agents/{id}/group` | puts the node in a chosen ring (reason required); `group_id: null` returns it to rule-based membership | `group.force.set`, `group.force.clear` |

### Release from the console only (2.0.1)

An API token of an administrator can release a ring like the console. To limit what a leaked token
can do, turn on **Release the rings from the console only** in the DSC settings page, tab "Deployment
group management" (`rollout_console_only`). It is **off by default**.

When it is on, a request that comes with an API token, or with a session in an `Authorization`
header, gets a `403` when it would:

- force, approve or unfreeze a ring, or end the global pause;
- change the policy of a ring, or remove a dependency;
- create, change or delete a group or one of its rules;
- turn off the deployment by group, the quarantine, or this setting;
- create, change or delete an account, change a password or the rules for the passwords, change the SAML settings, or accept a SAML identifier that can
  change (`saml_allow_mutable_nameid`): with these, a token could open its own session on the console.

Each refusal is written in the audit (`rollout.console_only.refused`). A token can still read, and
stop a deployment: freeze a ring, start the pause, cancel an approval. An alerting tool can then
stop a rollout.

> **What it does not prevent.** Scripts and Terraform need to manage the nodes, so a token can still:
>
> - change the tags of nodes, or force a node into a ring. **It can move nodes to a ring that is open,
>   one by one or many at once**, and they then get the version;
> - put a late node in maintenance or in the trash. The node no longer counts, and the next ring can
>   open.
>
> **To stop everything, use the global pause**: a token cannot end it. Only a ring that was forced open
> is still served.
>
> The setting does not stop a **stolen console session** either: it is a session of the console.

**Precedence at pull time:** force-open and manual freeze win over the global pause; the pause wins over the computed gate state. On a ring whose gate is disabled there is nothing to force: the global pause stops it in every case.

### Manual promotion approval (2.0.0-rc3)

A ring whose `promotion_mode` is `manual` stays in `manual_wait` once its
dependencies and observation window are satisfied: it is **ready but not
released**. Releasing it requires an administrator to **approve** the promotion
for that specific configuration version.

| Control | Scope | How | Effect | Audit action |
| --- | --- | --- | --- | --- |
| **Approve promotion** | one ring, **current version only** | `POST /api/v1/rollout/gates/{id}/approve` (`{"reason":"..."}` required) | releases the ring; nodes are served the current version until it changes | `rollout.gate.approve` |
| **Undo approval** | one ring, **current version only** | `POST /api/v1/rollout/gates/{id}/unapprove` (`{"reason":"..."}` required) | returns the ring to `manual_wait`; **refused** if a node has already been served this version | `rollout.gate.unapprove` |

Both are **admin-only** and require a justification. The approval is recorded on
the gate (`approved_version`, `approved_by`, `approved_at`, `approved_reason`)
and is **version-scoped**: if a newer configuration is published while the ring
is approved, the stored approval no longer matches the current version and the
gate returns to `manual_wait` (you must approve the new version too). This is by
design: an approval never silently carries over to a newer version. The nodes it
covers are recorded with it, so a node that joins or leaves is not a new version.

**Nothing to deploy, nothing to approve (2.0.0-rc6).** When every node of a ready ring already runs the current version of its configuration, successfully, the ring opens without an administrator: an approval would release nothing. It is recorded as an approval by `system`, with the reason `nothing to deploy: every node already runs this version`. So a ring that was closed for a moment, or deployment by group turned off and on again, asks for nothing as long as no new version was published.

- A node **in maintenance** that is behind counts: the ring waits, since the node would get the version at its return.
- A node that fails, or that has not reported yet, counts as behind too.
- A pre-enrolled node that never registered does not count, nor does a node without any configuration. At least one node must run the version.
- When the server cannot read the configuration of a node, the ring stays closed until the next evaluation (2.0.1).
- A node that joins later is served, as in any approved ring; its next version needs an approval.
- There is nothing to undo: freeze the ring to hold it.

**When an approval is lost or kept (2.0.0-rc3):**

| Event | Approval |
| --- | --- |
| A new version is published for the ring | **lost**: the new version needs its own approval |
| A dependency is no longer satisfied (an upstream node fails or falls back to another version) | **lost**: the gate closes, and the history shows `approval_revoked` with the cause. Once the dependency is satisfied again, the ring returns to `manual_wait` |
| A pre-enrolled node of the ring registers | kept, also when the registration compiles the node for its certificate (2.0.2). The approval can be **lost** if this compilation fails and is started again later |
| The certificate of a node of the ring changes | kept since 2.0.2, when only the encrypted credentials of its MOF change and its version comes from the repository |
| A node of the ring enters or leaves maintenance (2.0.0-rc4) | kept |
| The gate cannot be evaluated for a moment (database error) | kept |
| A node joins the ring or leaves it, and the approved nodes that remain keep the same configuration (2.0.0-rc5) | kept, and the new node is served; its **next** version needs an approval |
| No approved node is left in the ring (2.0.0-rc5) | **lost** |
| The ring is frozen, then unfrozen | kept |
| The global pause is turned on, then off | kept |
| An approval is given during the global pause | accepted: nothing is released until the pause ends |

**Preconditions and precedence (2.0.0-rc3):**

- `approve` succeeds only if a **fresh** evaluation still returns `manual_wait`.
  If the ring is `automatic`, has unmet dependencies, is still in its observation
  window, or is **frozen**, it answers **409**. A frozen ring wins over an
  approval. It also answers **409** if a configuration is published at the same
  moment: check the ring and approve again. A ring without any node cannot be
  approved either (**409**, 2.0.0-rc5): the approval would cover nothing.
- `unapprove` succeeds only while the approval is active **for the current
  version** and **no node of the ring has been served that version** since the
  approval (`agents.served_at`). Otherwise it answers **409** with the affected
  node count — the version is no longer recallable; use **Freeze** to stop the
  remaining nodes.
- An approval is distinct from an emergency **force**: it only releases a ring
  that is already ready, and it never touches the `forced_*` columns.

**Front end:** on the rings overview, a `manual_wait` ring shows a "Waiting for
approval" badge and the banner counts rings that need an action. On the ring
detail the "Approve promotion" button is shown only in `manual_wait`, and
"Undo approval" only while the ring is open through an approval (not a force).

## 7. How the decision reaches the node

![Checks made when a node asks for its configuration, in order](../img/diagrams/pull-decision.png)

1. A background task, the **rollout monitor**, evaluates every gated ring and writes the decision to the database. It runs every `rollout_monitor_interval_mins` (default 1) and **only while `group_deployment_enabled` is on**.
2. When a node pulls (`GetDscAction`), the server reads the node's cached ring and that ring's stored decision. It does not recompute anything per node, so the cost does not grow with the size of the ring.
3. If the gate is closed, frozen or paused, the node is told "OK" for each of its configurations: it **keeps what it runs**, the LCM stops pulling, and its heartbeat is still updated. **Exception (2.0.0-rc5):** when the ring froze **by itself**, a node whose last report is a failure of the **current** version is still served that version, so that it can recover; the ring opens again once enough nodes succeed. It never receives another version this way, and a manual freeze or the global pause still holds it.
4. `ConfigurationContent` and `ModuleContent` apply the same quarantine and gate check, so a node cannot bypass the gate by requesting the MOF or a module directly. A node in the trash is refused too (`403`), and a database error during the check answers `503`.

**Fail closed.** A stored decision is trusted only if it is **fresh** and **for the current configuration**:

- it must be newer than **twice the monitor interval** (minimum 2 minutes, maximum 120 minutes);
- a release decision (`open`, `forced_open`) must carry the current **configuration revision**, a global counter increased by every publish, assignment change, deletion or cleanup.

Otherwise the node is treated as blocked until the monitor refreshes the decision. Since 2.0.0-rc4 the gates are also evaluated **as soon as a node registers**, enters or leaves maintenance (2.0.1), and when a node asks for its configuration while the stored decision, open or closed, carries an older revision or does not exist yet: the request waits for an up-to-date evaluation (5 seconds at most) instead of being refused. Simultaneous requests share one evaluation. If the configuration revision cannot be read, nothing is released. A monitor that stops (crash, long interval) can therefore delay deployments, but cannot release a version.

## 8. Settings

| Setting | Where | Default | Meaning |
| --- | --- | --- | --- |
| `group_deployment_enabled` | database (`dsc_settings`), `GET/PUT /api/v1/dsc/settings` | `false` | Master switch for rings and gates. |
| `quarantine_enabled` | database (`dsc_settings`) | `1` on fresh install, `0` on upgrade | Master switch for quarantine (see §3). |
| `rollout_console_only` | database (`dsc_settings`), `GET/PUT /api/v1/dsc/settings` | `false` | Refuses to release a ring with an API token (see §6). |
| `rollout_monitor_interval_mins` | `config.json`, `dsc_pullserver` | `1` | How often gates are re-evaluated. Also sets the freshness bound (2×, capped at 120). |
| `rollout_membership_refresh_batch` | database (`dsc_settings`) | `1000` | No effect since 2.0.2: the monitor refreshes every node at each pass. Kept for the clients of the API. |
| `registration_validation_mode` | database (`dsc_settings`) | `strict` on fresh install, `lax` on upgrade | Related: rejects malformed `AgentId` / empty `NodeName` at registration. |

Per-ring policy (`gate_enabled`, `promotion_*`, `failure_tolerance_percent`, `observation_minutes`, `empty_dependency`) is stored in `group_rollout_policy`.

## 9. Where to look: UI and API

| Screen | Path |
| --- | --- |
| Rollout overview, per-ring gate, events, dependency map | `/web/rings/rollout` |
| Groups and rules | `/web/rings/groups` |
| Nodes page (shows each node's group; "Quarantine" is visible and filterable) | Nodes page of the console |

| API | Purpose | Role |
| --- | --- | --- |
| `GET /api/v1/rollout` | master switch, per-ring state, policy, progress | any authenticated user |
| `GET /api/v1/rollout/gates/{id}/events` | gate history | any authenticated user |
| `GET/POST /api/v1/rollout/groups/{id}/dependencies`, `DELETE .../dependencies/{depId}` | dependencies | read: any; write: admin |
| `PUT /api/v1/rollout/groups/{id}/policy` | ring policy | admin |
| `POST /api/v1/rollout/gates/{id}/force`, `/freeze`, `/unfreeze`, `/approve`, `/unapprove` | controls | admin |
| `PUT /api/v1/rollout/pause` | global pause | admin |
| `GET/POST /api/v1/groups`, `GET/PUT/DELETE /api/v1/groups/{id}` | groups | admin (reads too) |
| `GET/POST /api/v1/groups/{id}/rules`, `PUT/DELETE /api/v1/groups/rules/{ruleId}` | membership rules | admin |
| `GET /api/v1/groups/{id}/members`, `GET /api/v1/groups/orphaned[/members]` | members | admin |
| `POST /api/v1/groups/{id}/sync` | recompute the group's members, mark each for recompilation and start the compilation in the background | admin |
| `GET/PUT /api/v1/agents/{id}/group` | read / force a node's group | admin |
| `GET /api/v1/groups/overlaps` | list rings whose matching priority overlaps | admin |

The requests and responses are described in the [API v1 reference](../APIv1.md#progressive-rollout).

## 10. Audit, alerts, metrics

- **Audit actions:** `group.create`, `group.update`, `group.delete`, `group.rule.create|update|delete`, `group.force.set|clear`, `group.move`, `group.node.moved`, `group.sync`, `rollout.policy.update`, `rollout.dependency.add|remove`, `rollout.gate.force`, `rollout.gate.manual_freeze`, `rollout.gate.unfreeze`, `rollout.gate.auto_frozen`, `rollout.gate.blocked`, `rollout.gate.approve`, `rollout.gate.unapprove`, `rollout.pause`, `rollout.resume`, `rollout.console_only.refused`, `agent.maintenance.enter|exit`.
- **Alerts (notification tray):** one alert on the transition of a ring into *blocked* (`rollout.gate.blocked`, medium), an auto-freeze (`rollout.gate.auto_frozen`, high) and a force (`rollout.gate.force`, medium). They are raised on the transition, not on every pull or monitor tick.
- **Gate history (2.0.0-rc4):** besides the actions of administrators, the history of a ring records `open`, `closed` and `auto_frozen`, with the reason and the actor `system`. A ring that waits for an approval, or whose evaluation failed, is recorded as `closed`. The global pause is only in the audit.
- **Metrics (`/metrics`):** `dsc_rollout_enabled`, `dsc_rollout_gates` (by state), `dsc_rollout_nodes_total`, `dsc_rollout_nodes_validated`.

## 11. Setting up three rings: example

```text
1. POST /api/v1/groups   {"name":"dev",  "position":10}
2. POST /api/v1/groups   {"name":"prod", "position":30}
3. POST /api/v1/groups/{dev}/rules   {"match_on":"tag","tag_key":"env","tag_value":"dev","priority":10,"enabled":true}
4. POST /api/v1/groups/{prod}/rules  {"match_on":"tag","tag_key":"env","tag_value":"prod","priority":10,"enabled":true}
5. POST /api/v1/rollout/groups/{prod}/dependencies   {"depends_on_group_id": {dev}}
6. PUT  /api/v1/rollout/groups/{prod}/policy         {"promotion_percent":100,"failure_tolerance_percent":10}
7. Tag the nodes (env=dev / env=prod), then switch group_deployment_enabled on.
```

Check the result on `/web/rings/rollout`: `dev` is open, `prod` is closed with a reason such as `blocked by "dev": 60% validated (3/5) < 100%; awaiting: node1, node2`.

## 12. Troubleshooting

| Symptom | Likely cause | What to do |
| --- | --- | --- |
| New node enrolled but receives nothing | it is quarantined (no tag) | Add a tag, or force it into a ring with a reason. |
| Node in a ring but receives nothing | gate closed, frozen, paused or `manual_wait` | Open `/web/rings/rollout`; read the gate's reason. |
| Reason says `blocked by "X": N% validated … awaiting: …` | some nodes of X have not applied the version | Wait, put the missing node in maintenance, lower `promotion_percent`, or force the ring. |
| Reason says `blocked by empty group "X"` | no active, enrolled member in the upstream ring | Fix the rule, or set `empty_dependency` to `open`. |
| Reason says `no node has reported yet (N awaiting first report)` | the upstream ring holds only newly registered nodes | Wait for their first report. |
| Reason says `no enrolled node (N pre-enrolled)` | the upstream ring holds only pre-enrolled nodes | This is the intended empty-ring meaning: register the nodes (or wait for them to register) and they join the next version; or set `empty_dependency` to `open`. |
| Reason says `persisted decision is stale` or `different configuration version` | the monitor is not running or lags | Check that `group_deployment_enabled` is on and that the monitor task is scheduled; for a `different configuration version` that persists, look for `[ROLLOUT] evaluation on demand` errors in the log. |
| `403` on `ConfigurationContent` or `ModuleContent` | node quarantined or its ring is gated | Same as above; this is expected. |
| A ring awaited the observation window and stays closed | the monitor has not yet observed it for `observation_minutes` | Wait one monitor interval; check the `observation_minutes` policy. |
| A node tagged in bulk is still quarantined | (pre-2.0.0) bulk tag did not refresh the state | On 2.0.0 the bulk path refreshes quarantine; if it still shows quarantined, re-tag or force it into a ring. |
| A ring froze by itself | more than `failure_tolerance_percent` of its nodes fail to apply the **current** version | Publish a corrected version: failures of the previous one no longer count, and the ring opens under the usual conditions. |
| A ring cannot be deleted (`409`) | another ring depends on it | Remove that dependency first. |

## 13. Summary of known limitations

1. Pre-enrolled and merged nodes keep their tags and skip quarantine (§3).
2. A per-node enrollment key is not yet implemented; the registration key combined with a pre-enrolled name can inherit that ring (§3).
3. The rings only follow the first configuration of a node, in alphabetical order. Link one configuration per node ([#37](https://github.com/openinfraops/powershell-dsc-pullserver/issues/37)).

The bugs known in this version are in the [release note](../releases/release_v2.0.1.md#known-issues).
