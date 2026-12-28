# Release v2.0.1

Date: not released yet

Fixes for 2.0.0. This note is completed as the changes are merged in the branch `v2.0.1`.

## API changes

- `DELETE /api/v1/modules/delete` answers `409` when a current configuration still needs the
  module.
- `POST /api/v1/configuration_models` answers `400` when the file is empty or is not a compiled
  configuration.

## Changes

- **A click on "Run" is no longer lost.** The Scheduler page draws its table again every
  second. A click was ignored when the button was replaced between the press and the release
  of the mouse. The table is now drawn only when something changed, and never during a click.
- **A module still in use can no longer be deleted** (#72, #89, thanks to @Anshieee). The server
  names the configurations that need it. The name and the version of a module are read from
  the MOF whatever the order of its properties, which PowerShell 7 changes at each compilation.
- **An empty file or a text is no longer accepted as a MOF** (#69, #88, thanks to @Anshieee). It
  was published as the new version of the configuration, and the nodes could not apply it.
- **Fewer writes when the nodes contact the server** (#83, #92, thanks to @Anshieee). The date of
  the last use of a configuration is written at most once per hour, instead of at each contact.

## Impacted files

- `doc/releases/release_v2.0.1.md`
- `doc/README.md`
- `doc/APIv1.md`
- `doc/DatabaseSchema.md`
- `doc/webui/configurations.md`
- `internal/api/configuration_model_api.go`
- `internal/api/configuration_model_modules.go`
- `internal/api/module_delete.go`
- `internal/dsc/getdscaction_helpers.go`
- `internal/store/nodestore.go`
- `internal/assets/web/scheduler_config.js`
