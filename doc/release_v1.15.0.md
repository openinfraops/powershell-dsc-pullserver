# Release v1.15.0

Date: 2026-12-10

This release improves the node page UX: after an admin adds or removes a node
tag, the view now refreshes the agent so the **Recompute configuration** button
appears immediately (instead of requiring a manual page reload), and the report
selector / status chart now include every report the node sent back, including
failures and errors. Version markers are raised to the `1.15.0` line.

## API changes

**No API changes.** No endpoint, field or response shape changed. Both changes
are frontend-only (the node page re-fetches existing endpoints).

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

## Impacted files

- `web/node.js`
- `build/version.json`
- `db/schema_sqlite.sql`
- `db/schema_mssql.sql`
- `db/migration_v1.15.0.sql` (new)
- `doc/README.md`
