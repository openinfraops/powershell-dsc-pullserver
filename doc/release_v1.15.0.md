# Release v1.15.0

Date: 2026-12-10

This release improves the node page UX: after an admin adds or removes a node
tag, the view now refreshes the agent so the **Recompute configuration** button
appears immediately (instead of requiring a manual page reload), and the report
selector / status chart now include every report the node sent back, including
failures and errors. It also fixes a database bug that silently discarded
reports carrying errors, and closes a DOM-based XSS on the node properties and
drift pages. Version markers are raised to the `1.15.0` line.

## API changes

**No API changes.** No endpoint, field or response shape changed. The node page,
the report storage fix and the XSS hardening are frontend-only and/or internal
(SQL) changes; the frontend keeps calling the existing endpoints.

## Changes

### Node page: refresh the agent after adding/removing a tag

Adding or removing a node tag marks the agent `needs_recompile = 1`, which is
what reveals the **Recompute configuration** button on the node page. The page
was reloading only the tag list after a tag write and never re-fetched the
agent, so the button did not appear until the admin reloaded the whole page.

`web/node.js` now calls `refreshAgent()` in both the add-tag and delete-tag
success handlers (in addition to reloading the tags), so the Recompute
configuration button appears immediately after the write.

### Node page: show reports that failed / were not applied

The report selector and status chart loaded `GET /api/v1/agents/{id}/reports?mofapplied=1`,
which kept only reports whose `StatusData` contains a `MetaData` block
(`mof_applied = 1`). Failure/error reports (whose `StatusData` has no
`MetaData`, so `mof_applied = 0`) were stored and counted but **hidden** from
the node page.

`web/node.js` now loads `GET /api/v1/agents/{id}/reports` without the
`mofapplied` filter, so the selector and status chart list every report sent by
the node, including errors (the existing status colours render
success/failure/unknown).

### Fix: reports with errors were silently discarded (SQL Server)

When a report contained errors, `applyErrorGroups` ran an `UPDATE` that embedded
`CASE WHEN archived = 1 THEN ... END` in its `SET` clause. On **Microsoft SQL
Server** the `error_groups.archived` column is a `BIT` and T-SQL rejects that
expression (error 4145: *an expression of non-boolean type ... near THEN*).

Because error grouping runs inside the same transaction as the report insert,
that failure rolled the **whole report back** while the handler still returned
HTTP 200 — so reports carrying errors were stored as if successful but then
silently removed. The `mof_applied` reports stayed visible, which masked the
problem.

`internal/db/error_groups.go` now splits the reappear logic into two
dialect-neutral `UPDATE`s (one always refreshes the base fields, a second only
unarchives + reopens when `archived = 1`), so the queries run identically on
SQLite and SQL Server and a report is no longer rolled back. Failed/error
reports are now persisted and surfaced on the node page.

### Security: prevent DOM XSS on the node properties and drift pages

Several jQuery execution sinks were fed potentially untrusted data, allowing
DOM-based cross-site scripting:

- `web/node_properties.js` — node-property values (and the property-name
  options) were concatenated raw into an HTML string and injected via
  `.html()`. Rows/options are now built with jQuery DOM methods (`.text()`,
  `.attr()`, `.append()`) so values are rendered as text, never as HTML.
- `web/error_groups.js` — the drift-table cells used `.html()` sinks for the
  resource (escaped) and the status/type badges. The badge helpers now return
  jQuery elements appended with `.append()`, and the resource cell renders with
  `.text()` inside a `<code>`, so no untrusted value reaches an `.html()` sink.

## Impacted files

- `web/node.js`
- `web/node_properties.js`
- `web/error_groups.js`
- `internal/db/error_groups.go`
- `build/version.json`
- `db/schema_sqlite.sql`
- `db/schema_mssql.sql`
- `db/migration_v1.15.0.sql` (new)
- `doc/README.md`
