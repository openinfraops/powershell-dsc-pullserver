# Release v2.0.1

Date: not released yet

Fixes for 2.0.0. This note is completed as the changes are merged in the branch `v2.0.1`.

## API changes

Module uploads now use the root manifest's ModuleVersion, ignoring dependency
versions and comments. A ZIP without a root manifest must use Name_1.2.zip
(the last underscore separates the version). Missing or invalid versions
return HTTP 400. Versions must have two to four numeric components.

Existing rows are unchanged. Check the Modules page against the original
manifests. For any wrong version, keep the original archive, delete the
incorrect entry and upload the archive again.

## Changes

- **A click on "Run" is no longer lost.** The Scheduler page draws its table again every
  second. A click was ignored when the button was replaced between the press and the release
  of the mouse. The table is now drawn only when something changed, and never during a click.

- Read the root ModuleVersion in uploaded ZIP and NuGet modules (#71).

## Impacted files

- `doc/releases/release_v2.0.1.md`
- `doc/README.md`
- `internal/api/module_fuzz_test.go`
- `internal/api/module_manifest.go`
- `internal/api/module_manifest_test.go`
- `internal/api/module_upload.go`
- `internal/api/module_upload_test.go`
- `internal/assets/web/scheduler_config.js`
