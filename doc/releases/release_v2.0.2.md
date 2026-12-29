# Release v2.0.2

Date: not released yet

Fixes for 2.0.1. This note is completed as the changes are merged in the branch `v2.0.2`.

## API changes

- **Breaking** (#146). `POST /api/v1/users/{id}/active` now returns `400` when the `active` query parameter is missing, empty, or unrecognized. Send `true` or `1` to activate, or `false` or `0` to deactivate. The words are case-insensitive. Success returns `204`. Attempting to deactivate the last active administrator returns `409`.

## Changes

### User activation

Previously, an omitted or mistyped `active` value could deactivate a user and end their console sessions. The server now rejects these requests before changing the account.

### Tests of the DSC protocol

New tests send the requests of a node through the real DSC routes, with a client certificate, and check the whole answer: code, headers and body. They run on SQLite and on SQL Server at each pull request (#151). The registration is the first operation covered. The server itself does not change.

## Impacted files

- `internal/api/user_api.go`
- `internal/api/user_api_active_test.go`
- `doc/APIv1.md`
- `.github/workflows/ci.yml`
- `internal/routes/dsc_protocol_test.go`
- `internal/routes/dsc_protocol_register_test.go`
- `internal/testutil/mssql.go`
- `internal/testutil/testutil.go`
- `doc/releases/release_v2.0.2.md`
- `doc/README.md`
