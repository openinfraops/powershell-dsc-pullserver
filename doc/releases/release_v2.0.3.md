# Release v2.0.3

Date: not released yet

This version follows 2.0.2.

## API changes

- **Breaking** (#144). `DELETE /api/v1/modules/delete` and `DELETE /api/v1/configuration_models` answer `404` when the `id` does not exist. They answered `500`. A script that looks for the `500` must look for the `404`.
- **Breaking** (#74). `POST /api/v1/users` and `POST /api/v1/users/{id}/password` answer `400` for a password that does not meet the rules: 12 characters by default, without the names or the e-mail of the user. A script that creates accounts with a short password must change it. The second route also answers `404` for an unknown account and `409` for an account that signs in with SAML: it answered `204`.
- New: `GET /api/v1/rollout` returns `decision` for each ring: what a node of the ring gets now. `gate` does not change (#42).
- **Breaking** (#74). When an administrator creates an account or resets its password, the user must choose another password at the next sign-in. Until then, the routes of the API answer `403` to this session. The API tokens of the account are not concerned. A script that creates an account and then signs in with its password must use an API token, or an administrator turns the rule off in Administration > Authentication.
- New: `POST /api/v1/my/password`, `GET` and `PUT /api/v1/authentication/settings`. `GET /api/v1/my` returns `source` and `password_rules` (#74).

## Changes

### Passwords: change your own, and rules that you choose

A local user can change their own password on the profile page, after giving the current one. Until now, only an administrator could do it, and then knew the password (#74).

An administrator chooses the rules for the passwords in Administration > Authentication: the minimum length (12 by default), the kinds of characters (off by default), and the refusal of the name or the e-mail of the user (on by default), the previous passwords that cannot be used again and the maximum age (off by default), and the limits on the failed sign-ins (as before by default). They apply when a password is set. **The current passwords keep working after the update.** A password that is too long, more than 72 bytes, now gets an explanation instead of an error `500`.

A password chosen by an administrator must be changed at the first sign-in. This is on by default, and concerns the accounts created or reset after the update. The console then only shows the page to choose a new password.

See [Authentication](../webui/authentication.md#passwords-of-the-local-accounts). Migrations `0013_v2_0_3_authentication` and `0014_v2_0_3_password_lifetime` add the rules.

### Deleting a module or a configuration that does not exist

The server answered `500`, so a script took it for a failure of the server, and it counted as an error in the metrics. It now answers `404`. A real error of the database is still a `500`, and its detail is now in the log (#144).

### The address of the client in the audit

Some actions had no address in the audit: a node moved to the trash, restored or purged, an account deleted, activated or with a new password, a module or a configuration added or deleted, and the SAML settings. Others had the address of the connection, with its port, so the one of the reverse proxy: an account created or updated, the scheduler, and the SAML sign-in. They now all have the address of the client, without a port (#145).

Behind a reverse proxy, this needs its address in `web_ui.trusted_proxies`. The entries already in the audit do not change. See [Audit](../Audit.md).

### The dashboard of a server without a node

`GET /api/v1/agents?stats` answered `500` when the server had no node, or when all of them were in the trash. The dashboard of a new server was then incomplete, and its Zabbix items had no value. The numbers are now 0.

### PowerShell module: add and remove modules and configurations

Four commands of the module `DSCPullServer` sent requests that the server refused. They work again, with PowerShell 7 and Windows PowerShell 5.1 (#141):

- `Add-DSCPullServerModule` and `Add-DSCPullServerConfiguration` send the file as the API expects. With Windows PowerShell 5.1, a relative path is now read from the current folder of PowerShell.
- `Remove-DSCPullServerModule` has a new parameter `-Version`. When the server has several versions of the module and none is given, the command removes nothing and lists them.
- `Remove-DSCPullServerConfiguration` removes the current version. The old versions stay.

An unknown name gives an error. The module is now in version 1.0.2: install it again where you use it.

### Deployment rings: the console shows what the nodes get

The rings page showed the last state stored by the monitor. A ring could be shown closed while its nodes were served, or open while they were refused. The page now shows the decision that a node gets, with its reason (#42):

- **Orphaned** is shown closed when its nodes are refused.
- When the monitor is stopped, the rings are shown in error, with the reason.
- A ring whose gate is disabled is shown open, and a paused one is shown paused.
- While "deploy by group" is off, no state and no reason are shown.

A node that registers while "deploy by group" is off is now placed in its ring at once. The group page and the rings page then count the same nodes. What the nodes receive does not change.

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
- `internal/api/agent_stats_empty_test.go`
- `internal/api/audit_address_test.go`
- `internal/api/module_upload.go`
- `internal/api/saml_config_api.go`
- `internal/api/scheduler_run_test.go`
- `internal/api/scheduler_config_api.go`
- `internal/api/user_api.go`
- `internal/web/saml_login.go`
- `powershell/DSCPullServer/DSCPullServer.psm1`
- `powershell/DSCPullServer/DSCPullServer.psd1`
- `internal/api/powershell_module_commands_test.go`
- `build/version.json`
- `cmd/go-dsc-pull/bootstrap_admin.go`
- `doc/DatabaseSchema.md`
- `doc/dscpull/rollout.md`
- `doc/webui/authentication.md`
- `doc/webui/permissions.md`
- `doc/webui/storage.md`
- `frontend-tests/passwords.test.js`
- `internal/api/password_api.go`
- `internal/api/password_api_test.go`
- `internal/assets/templates/profile.tmpl`
- `internal/assets/templates/saml_config.tmpl`
- `internal/assets/templates/user_password.tmpl`
- `internal/assets/web/own_password.js`
- `internal/assets/web/password_policy.js`
- `internal/assets/web/user_edit.js`
- `internal/assets/web/user_password.js`
- `internal/assets/web/users.js`
- `internal/routes/web_routes.go`
- `internal/store/migrations/0013_v2_0_3_authentication.sqlite.sql`
- `internal/store/migrations/0013_v2_0_3_authentication.mssql.sql`
- `internal/store/migrations/0014_v2_0_3_password_lifetime.sqlite.sql`
- `internal/store/migrations/0014_v2_0_3_password_lifetime.mssql.sql`
- `internal/store/authentication_settings.go`
- `internal/assets/templates/password.tmpl`
- `internal/auth/auth.go`
- `internal/auth/login_ratelimit.go`
- `internal/web/web_jwt_auth.go`
- `doc/dscpull/security.md`
- `internal/store/migrations_runner.go`
- `internal/store/password_policy.go`
- `internal/store/user_session.go`
- `frontend-tests/rollout_decision.test.js`
- `internal/api/rollout_api.go`
- `internal/api/rollout_decision_test.go`
- `internal/assets/web/rollout.js`
- `internal/dsc/registration_ring_test.go`
- `internal/store/rollout.go`
- `internal/store/rollout_refresh.go`
