# Release v2.0.2

Date: not released yet

Fixes for 2.0.1. This note is completed as the changes are merged in the branch `v2.0.2`.

## API changes

**No API changes** so far.

## Changes

### Tests of the DSC protocol

New tests send the requests of a node through the real DSC routes, with a client certificate, and check the whole answer: code, headers and body. They run on SQLite and on SQL Server at each pull request (#151). The registration is the first operation covered. The server itself does not change.

### SQL Server: dates of the certificates with a French login

SQL Server reads a date written as text with the language of the login. With a login whose date format is `dmy`, such as French, the end date of a node certificate was read wrong, without an error: a day after the 12th was ignored, and for the other days the day and the month were swapped. The counters of expired and expiring certificates, the filter "certificates at risk" of the Nodes page and the CSV export were wrong. They no longer depend on the language of the login. The stored dates were right: there is nothing to correct in the database.

`migrate --check` never showed its warning about the date format, because its query failed. It now warns when the login puts the day before the month.

The CI also runs the SQL Server tests with a French login.

## Impacted files

- `internal/api/agent_datatable.go`
- `internal/api/certificate_dates_test.go`
- `internal/store/migrate_check.go`
- `internal/store/mssql_integration_test.go`
- `internal/store/mssql_login_language_test.go`
- `doc/RELEASING.md`
- `doc/installation.md`
- `.github/workflows/ci.yml`
- `internal/routes/dsc_protocol_test.go`
- `internal/routes/dsc_protocol_register_test.go`
- `internal/testutil/mssql.go`
- `internal/testutil/testutil.go`
- `doc/releases/release_v2.0.2.md`
- `doc/README.md`
