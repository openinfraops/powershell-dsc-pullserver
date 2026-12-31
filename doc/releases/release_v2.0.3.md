# Release v2.0.3

Date: not released yet

This version follows 2.0.2.

## API changes

- **Breaking** (#144). `DELETE /api/v1/modules/delete` and `DELETE /api/v1/configuration_models` answer `404` when the `id` does not exist. They answered `500`. A script that looks for the `500` must look for the `404`.

## Changes

### Deleting a module or a configuration that does not exist

The server answered `500`, so a script took it for a failure of the server, and it counted as an error in the metrics. It now answers `404`. A real error of the database is still a `500`, and its detail is now in the log (#144).

## Impacted files

- `doc/releases/release_v2.0.3.md`
- `doc/README.md`
- `doc/APIv1.md`
- `internal/api/module_delete.go`
- `internal/api/configuration_model_api.go`
- `internal/api/delete_unknown_test.go`
