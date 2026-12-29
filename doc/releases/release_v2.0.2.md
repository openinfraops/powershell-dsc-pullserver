# Release v2.0.2

Date: not released yet

Fixes for 2.0.1. This note is completed as the changes are merged in the branch `v2.0.2`.

## API changes

**No API changes** so far.

## Changes

### Tests of the DSC protocol

New tests send the requests of a node through the real DSC routes, with a client certificate, and check the whole answer: code, headers and body. They run on SQLite and on SQL Server at each pull request (#151). The registration is the first operation covered. The server itself does not change.

## Impacted files

- `.github/workflows/ci.yml`
- `internal/routes/dsc_protocol_test.go`
- `internal/routes/dsc_protocol_register_test.go`
- `internal/testutil/mssql.go`
- `internal/testutil/testutil.go`
- `doc/releases/release_v2.0.2.md`
- `doc/README.md`
