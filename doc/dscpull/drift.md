# Configuration drift detection & event retention

The pull server detects **configuration drift**: resources on a node whose state
changes (flips out of / into the desired state) on successive reports while the
node's configuration identity (the MOF checksum) has **not** changed. Drift is a
signal that the node has diverged from the published configuration — a resource
is being corrected and then drifts again, or repeatedly fails to reach the
desired state.

## How it works

Each report's `status_data` JSON is inspected for a MOF checksum and the
resource entries. When a checksum is present, the resources are compared against
the previous report for the same (agent, checksum, resource):

- A resource that is **in** the desired state is `resolved`.
- A resource that is **not** in the desired state on the first observation is a
  `regression`.
- A resource that flips between the two states within the drift period is a
  `flip` (a recurring drift).

The result is stored in two tables:

| Table | Purpose |
|---|---|
| `drift_state` | One row per (agent, config checksum, resource) tracking the last state, so transitions can be detected incrementally per report. |
| `drift_events` | One row per drift event (regression / flip), with `first_seen`, `last_seen`, `transition_count` and a `status` (`open` / `resolved`). |

An **open** event represents active drift and drives the alerts. When the
resource returns to the desired state, the event becomes **resolved**. The
periodic drift task selects open events not alerted within the repeat window,
marks them alerted and emits the alert.

## Configuration

Every drift knob is **DB-first**: the value is resolved as `dsc_settings`
(database, hot-adjustable via `GET`/`PUT /api/v1/dsc/settings`) **>**
`config.json` **>** built-in default. A `NULL` database value falls back to
`config.json`, then to the default.

| Key | Default | Purpose |
|---|---|---|
| `enable_drift_detection` | `false` | Enable drift detection. |
| `drift_detection_interval_mins` | `5` | Frequency (minutes) of the drift detection/alert task. |
| `drift_transition_threshold` | `2` | Number of state flips within the drift period for a `flip` to be flagged. |
| `drift_period_hours` | `24` | Window (hours) within which transitions are counted. |
| `drift_alert_repeat_minutes` | `360` | Minimum delay between two alerts for the same event (`0` = no dedup). |
| `drift_max_resources_per_report` | `1000` | **Safety cap** on resources recorded from a single report (see below). |

### Cap resources per report

`drift_max_resources_per_report` bounds the number of resources recorded for
drift detection from a single report. A report that carries more resource
entries than this limit is **truncated** — only the first `N` resources are
recorded, and a `WARN [DRIFT]` is logged so the operator can raise the cap if it
is a legitimate large configuration.

This guards against a misbehaving or malicious node, or a pathological
configuration, creating an unbounded number of `drift_state` / `drift_events`
rows in a single report transaction. Normal configurations are well below the
default (`1000`).

## Drift event retention

Resolved drift events accumulate as a historical record. A periodic task deletes
resolved events that have not been seen for longer than the retention window.
**Open** events (active drift) are never deleted — they are the live signal the
alerts are driven by.

| Key | Default | Purpose |
|---|---|---|
| `enable_drift_retention_cleanup` | `false` | Enable the periodic deletion of resolved drift events. |
| `drift_retention_days` | `30` | Age (days) after which a **resolved** event is deleted. Task requires `> 0`. |
| `drift_retention_interval_mins` | `1440` | Execution interval (minutes) of the retention task. |

The task logs `INFO [DRIFT RETENTION] Deleted N resolved drift event(s)` on
completion.

## Upgrade migration (config.json → database)

On an upgrade (the **stored** database version — read *before* the schema is
re-applied — is older than the application version), the server performs a
**one-way** migration of the drift knobs from `config.json` into the
`dsc_settings` table. It copies each knob **only where the database value is
`NULL`**:

- A value already present in the database is **never overwritten** (an
  operator's runtime choice always wins).
- `enable_drift_detection` is imported **only when it is explicitly `true`** in
  `config.json`. Config uses a plain bool (default `false`), so an absent key is
  indistinguishable from an explicit `false`; importing `false` would wrongly
  freeze the feature off. A `false`/absent value leaves the database `NULL`, so
  the default still applies.
- Integer knobs are imported **only when `config.json` sets them to a positive
  value** (`> 0`).

After the import, the database is the authoritative source for the imported
knobs; the import itself is idempotent (running it again is a no-op because the
values are no longer `NULL`).

## Related pages

- [DSC Pull Server configuration](configuration.md) — the `dsc_pullserver` block and the DB-first settings.
- [Configuration reference](../Configuration.md) — exhaustive per-key reference.
- [Errors](../webui/errors.md) — error detection & triage.
