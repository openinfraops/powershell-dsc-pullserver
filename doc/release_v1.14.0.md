# Release v1.14.0

Date: 2026-12-09

This release is a version-alignment housekeeping release. It brings the
application and database version markers onto the `1.14.0` line (they had
remained on `1.12.0` through the `1.13.x` releases) and retires the superseded
`v1.13.1` release note, which is fully covered by the `v1.13.2` note.

## API changes

**No API changes.** No endpoint, field or response shape changed. The version
markers are internal: the binary version (`build_version`, from
`build/version.json` via `buildinfo.Version`) and the stored database version
(`dsc_infra_info.db_version`, reported as `db_version` by the About API) are
raised to `1.14.0`. Existing integrations are unaffected.

## Changes

### Version markers raised to 1.14.0

The application and database version surfaced in the About page and in the
Windows binary metadata was still `1.12.0` even though the `1.13.x` releases
had shipped. This release aligns them on the `1.14.0` line:

- `build/version.json` → `1.14.0` (the binary/product version consumed by
  `build-windows.ps1` for `buildinfo.Version` and the Windows PE metadata).
- `db/schema_sqlite.sql` and `db/schema_mssql.sql` → `dsc_infra_info.db_version`
  `1.14.0` (column default, the row seed, and the unconditional startup
  `UPDATE`), which is the value the About API reports as `db_version`. Because
  the schema file raises the version on every startup, an existing database is
  updated automatically.
- `db/migration_v1.14.0.sql` (new) → an explicit `db_version` bump for
  deployments that prefer a materialized migration; schema evolution continues
  to be applied idempotently at startup via the `Ensure*Schema` path.

### Retire the superseded v1.13.1 release note

The `v1.13.1` release note is removed; its content is covered by the
`v1.13.2` note (which merged it and added the `v1.13.2` changes). The release
-notes index now points at `v1.13.2`.

## Impacted files

- `build/version.json`
- `db/schema_sqlite.sql`
- `db/schema_mssql.sql`
- `db/migration_v1.14.0.sql` (new)
- `doc/release_v1.13.1.md` (removed)
- `doc/README.md`
