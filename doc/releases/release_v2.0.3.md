# Release v2.0.3

Date: not released yet

This version follows 2.0.2.

## API changes

- **Breaking** (#144). `DELETE /api/v1/modules/delete` and `DELETE /api/v1/configuration_models` answer `404` when the `id` does not exist. They answered `500`. A script that looks for the `500` must look for the `404`.

## Changes

### Deleting a module or a configuration that does not exist

The server answered `500`, so a script took it for a failure of the server, and it counted as an error in the metrics. It now answers `404`. A real error of the database is still a `500`, and its detail is now in the log (#144).

### The address of the client in the audit

Some actions had no address in the audit: a node moved to the trash, restored or purged, an account deleted, activated or with a new password, a module or a configuration added or deleted, and the SAML settings. Others had the address of the connection, with its port, so the one of the reverse proxy: an account created or updated, the scheduler, and the SAML sign-in. They now all have the address of the client, without a port (#145).

Behind a reverse proxy, this needs its address in `web_ui.trusted_proxies`. The entries already in the audit do not change. See [Audit](../Audit.md).

### PowerShell module: add and remove modules and configurations

Four commands of the module `DSCPullServer` sent requests that the server refused. They work again, with PowerShell 7 and Windows PowerShell 5.1 (#141):

- `Add-DSCPullServerModule` and `Add-DSCPullServerConfiguration` send the file as the API expects. With Windows PowerShell 5.1, a relative path is now read from the current folder of PowerShell.
- `Remove-DSCPullServerModule` has a new parameter `-Version`. When the server has several versions of the module and none is given, the command removes nothing and lists them.
- `Remove-DSCPullServerConfiguration` removes the current version. The old versions stay.

An unknown name gives an error. The module is now in version 1.0.2: install it again where you use it.

## Impacted files

- `doc/releases/release_v2.0.3.md`
- `doc/README.md`
- `doc/APIv1.md`
- `internal/api/module_delete.go`
- `internal/api/configuration_model_api.go`
- `internal/api/delete_unknown_test.go`
- `doc/Audit.md`
- `doc/Configuration.md`
- `internal/api/agent_api.go`
- `internal/api/agent_bulk_api.go`
- `internal/api/audit_address_test.go`
- `internal/api/module_upload.go`
- `internal/api/saml_config_api.go`
- `internal/api/scheduler_config_api.go`
- `internal/api/user_api.go`
- `internal/web/saml_login.go`
- `powershell/DSCPullServer/DSCPullServer.psm1`
- `powershell/DSCPullServer/DSCPullServer.psd1`
- `internal/api/powershell_module_commands_test.go`
