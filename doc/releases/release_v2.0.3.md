# Release v2.0.3

Date: not released yet

This version follows 2.0.2.

## Read this first: API tokens now expire

Every API token has an expiry date, at most 365 days after its creation (#75). An expired token gets a `401`, on `/metrics` too.

**Nothing stops on the day of the update.** The tokens that exist keep working, and end **365 days after the update**. Before that day, renew each of them: create another token on the profile page of its account, change it where it is used, then revoke the old one. Both work in the meantime.

| What uses a token | What to do |
| --- | --- |
| Zabbix, Prometheus | Read `/metrics` with `web_ui.metrics_token`, which does not expire. Set it on the server, **then** import the new Zabbix template and set its macro `{$METRICS_TOKEN}`. The other items still use `{$TOKEN_API}`: renew it |
| Terraform | Renew the `token` of the provider. The nodes and the state do not change |
| PowerShell, scripts | Renew the token. A script that creates tokens keeps working: without `expires_in_days`, a token gets the longest lifetime |

The console warns the owner and the administrators 30 days before the end, then 7 days before. See [API tokens](../webui/authentication.md#api-tokens) and [Integrations](../Integrations.md).

## Security: the address of the client behind a proxy

When a reverse proxy listed in `web_ui.trusted_proxies` adds its own `X-Forwarded-For` line, like HAProxy with `option forwardfor`, the server read the line of the client instead. A client could then choose its address: the limits on the failed sign-ins did not stop it, and the audit had a false address. All the lines are now read. This also concerns 2.0.2 and older versions: **update if you have such a proxy**. A server without `trusted_proxies`, or behind a proxy that completes the line, like nginx with `$proxy_add_x_forwarded_for`, is not concerned.

## Security: the CSV export of the audit

The name typed at a failed sign-in was written as it is in the CSV export of the audit. Somebody without an account could put a formula there, which a spreadsheet could run when an administrator opened the file. A cell that starts like a formula now gets a `'` before it, as in the exports of the nodes and of the reports. This also concerns 2.0.2 and older versions: **do not open an export of the audit made by them in a spreadsheet**. The JSON export does not change.

## API changes

- **Breaking** (#144). `DELETE /api/v1/modules/delete` and `DELETE /api/v1/configuration_models` answer `404` when the `id` does not exist. They answered `500`. A script that looks for the `500` must look for the `404`.
- **Breaking** (#74). `POST /api/v1/users` and `POST /api/v1/users/{id}/password` answer `400` for a password that does not meet the rules: 12 characters by default, without the names or the e-mail of the user. A script that creates accounts with a short password must change it. The second route also answers `404` for an unknown account and `409` for an account that signs in with SAML: it answered `204`.
- New: `GET /api/v1/rollout` returns `decision` for each ring: what a node of the ring gets now. `gate` does not change (#42).
- **Breaking** (#74). When an administrator creates an account or resets its password, the user must choose another password at the next sign-in. Until then, the routes of the API answer `403` to this session. The API tokens of the account are not concerned. A script that creates an account and then signs in with its password must use an API token, or an administrator turns the rule off in Administration > Authentication.
- **Breaking** (#75). An API token expires: the API and `/metrics` then answer `401`. `POST /api/v1/users/{id}/tokens` accepts `expires_in_days`, answers `400` when it is above the maximum, and returns `expires_at`.
- New (#75): `GET /api/v1/tokens` for the administrators. `GET /api/v1/users/{id}/tokens` returns `expires_at` and `last_used_at`, and `GET /api/v1/my` returns `api_token_max_days`.
- **Breaking** (#74). `POST /api/v1/users/{id}/password` answers `403` for your own account: use `POST /api/v1/my/password`, which needs the current password and a console session. A script that changed the password of its own account must use another administrator account.
- **Breaking** (#75). `POST /api/v1/users/{id}/tokens` answers `409` when the account already has 10 active tokens (it answered `500`), and `400` for a label of more than 255 characters.
- **Breaking** (#75). With an API token, the API answers `503` when the database does not answer. It answered `401`.
- `POST /api/v1/users` also accepts a boolean for `is_active`. Without this field, the account is still created inactive.
- `GET /api/v1/agents?stats` answers `200` with zeros when there is no node. It answered `500`.
- New: `POST /api/v1/my/password`, `GET` and `PUT /api/v1/authentication/settings`. `GET /api/v1/my` returns `source` and `password_rules` (#74).

## Changes

### Passwords: change your own, and rules that you choose

A local user can change their own password on the profile page, after giving the current one. Until now, only an administrator could do it, and then knew the password (#74).

An administrator chooses the rules for the passwords in Administration > Authentication: the minimum length (12 by default), the kinds of characters (off by default), and the refusal of the name or the e-mail of the user (on by default), the previous passwords that cannot be used again and the maximum age (off by default), and the limits on the failed sign-ins (as before by default). They apply when a password is set. **The current passwords keep working after the update.** A password that is too long, more than 72 bytes, now gets an explanation instead of an error `500`.

A password chosen by an administrator must be changed at the first sign-in. This is on by default, and concerns the accounts created or reset after the update. The console then only shows the page to choose a new password.

An administrator who forgets their password needs another administrator to set a new one: **keep two administrator accounts**.

See [Authentication](../webui/authentication.md#passwords-of-the-local-accounts). Migrations `0013_v2_0_3_authentication` and `0014_v2_0_3_password_lifetime` add the rules.

### API tokens: an end, a last use, and warnings

- The lifetime is chosen when the token is created. The administrators set the maximum in Administration > Authentication, from 1 to 365 days.
- The profile page shows the end and the last use of each token. Administration > Users lists the tokens of all the accounts, the first to end first.
- The owner and the administrators are warned after the sign-in, and the administrators also in the security notifications. The window of 2.0.1 that announced this change is gone.
- `/metrics` has five new numbers, and the Zabbix template has alerts at 30 days, at 7 days (later for a token that was created for a short time), for an expired token that is still used, and when the API gives nothing. Import the template again.
- The creation, the revocation and the deletion of a token are in the audit, never the token.
- The last sign-in of an account that uses a token is now written once per hour, and no longer at each request.
- The PowerShell module has a new command, `Test-DSCPullServerToken`, to check a token after a renewal.
- When a token creates another one, the audit names it and the administrators are notified.
- A label has at most 255 characters. A longer one gets a `400`.
- An 11th active token for an account is refused with the reason.
- When the database does not answer, a request with an API token gets a `503`, and no longer a `401` that looked like a bad token.

Migration `0015_v2_0_3_token_lifetime` adds the dates (#75).

### Deleting a module or a configuration that does not exist

The server answered `500`, so a script took it for a failure of the server, and it counted as an error in the metrics. It now answers `404`. A real error of the database is still a `500`, and its detail is now in the log (#144).

### An update interrupted at the wrong moment

With SQLite, a server stopped just after a migration, and before it was recorded, ran it again at the next start and refused to start: `duplicate column name`. The migration and its record are now written together, also in the script of `migrate --out`.

### The address of the client in the audit

Some actions had no address in the audit: a node moved to the trash, restored or purged, an account deleted, activated or with a new password, a module or a configuration added or deleted, and the SAML settings. Others had the address of the connection, with its port, so the one of the reverse proxy: an account created or updated, the scheduler, and the SAML sign-in. They now all have the address of the client, without a port (#145).

Behind a reverse proxy, this needs its address in `web_ui.trusted_proxies`. The entries already in the audit do not change. See [Audit](../Audit.md).

### The author of an action in the audit

The author was also looked for by first name. An account whose first name was the e-mail of another one could appear as the author of its actions. The author is now found by e-mail only.

### Creating an active account with the API

`POST /api/v1/users` accepts `"is_active": true`, like `PUT`. It refused the boolean, and only took the texts `"1"` and `"true"`. Without this field, the account is still created inactive: the API documentation now says so.

### Uploading a configuration

`POST /api/v1/configuration_models` put the current version aside, then added the new one, in two steps. When the database stopped in between, the nodes had no current version any more. Uploads of the same configuration at the same moment could leave several current versions. Both steps are now done together, as `PUT` and the import of the repository already do:

- A failure leaves the current version in place.
- Uploads at the same moment run one after the other, and leave one current version.
- If an older server left several current versions, the next upload with another content leaves one.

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

### Go module: the version 2 is visible on pkg.go.dev

The path of the Go module did not end with `/v2`, so Go refused the tags `v2.0.0` and `v2.0.2`, and pkg.go.dev still showed 1.16.0. The path is now `github.com/openinfraops/powershell-dsc-pullserver/v2`. This changes nothing for an installed server.

## Impacted files

- `go.mod`, and the import paths of all the Go files
- `cmd/go-dsc-pull/doc.go`
- `internal/api/doc.go`
- `internal/api/module_list.go`
- `errcheck.exclude`
- `.github/workflows/ci.yml`
- `scripts/build-windows.ps1`
- `README.md`
- `internal/api/audit_list.go`
- `internal/api/audit_export_cells_test.go`
- `internal/api/user_create_active_test.go`
- `internal/auth/forwarded_lines_test.go`
- `internal/routes/own_password_reset_test.go`
- `internal/store/migrate_out.go`
- `internal/store/password_history_rule_test.go`
- `internal/store/api_token_limit_test.go`
- `internal/store/migrations_atomic_test.go`
- `doc/releases/release_v2.0.3.md`
- `internal/api/error_groups_api.go`
- `internal/api/audit_actor_test.go`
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
- `contrib/zabbix/zabbix_template.yml`
- `doc/Integrations.md`
- `frontend-tests/token_notice.test.js`
- `frontend-tests/token_tables.test.js`
- `internal/api/api_token_api.go`
- `internal/api/api_token_api_test.go`
- `internal/api/metrics_api.go`
- `internal/app/main_tasks.go`
- `internal/assets/templates/menu.tmpl`
- `internal/assets/templates/users.tmpl`
- `internal/assets/web/all_tokens.js`
- `internal/assets/web/profile.js`
- `internal/assets/web/token_notice.js`
- `internal/auth/auth_metrics.go`
- `internal/schema/api_token.go`
- `internal/store/api_token.go`
- `internal/store/api_token_lifetime.go`
- `internal/store/api_token_lifetime_test.go`
- `internal/store/migrations/0015_v2_0_3_token_lifetime.sqlite.sql`
- `internal/store/migrations/0015_v2_0_3_token_lifetime.mssql.sql`
- `powershell/DSCPullServer/DSCPullServer.Session.ps1`
- `doc/dscpull/configuration.md`
- `internal/store/password_policy.go`
- `internal/store/user_session.go`
- `frontend-tests/rollout_decision.test.js`
- `internal/api/rollout_api.go`
- `internal/api/rollout_decision_test.go`
- `internal/assets/web/rollout.js`
- `internal/dsc/registration_ring_test.go`
- `internal/store/rollout.go`
- `internal/store/rollout_refresh.go`
- `cmd/go-dsc-pull/bootstrap_admin_test.go`
- `frontend-tests/rollout.test.js`
- `internal/api/agent_preenroll_active_test.go`
- `internal/api/agent_rotate_cert_api_test.go`
- `internal/api/audit_sensitive_test.go`
- `internal/api/login_ratelimit_api_test.go`
- `internal/api/module_delete_test.go`
- `internal/api/monitoring_test.go`
- `internal/api/orphaned_group_api_test.go`
- `internal/api/t62_helpers_test.go`
- `internal/api/user_api_apitoken_actor_test.go`
- `internal/api/user_api_token_legacy_test.go`
- `internal/app/scheduled_tasks_test.go`
- `internal/auth/isadmin.go`
- `internal/auth/isadmin_active_test.go`
- `internal/dsc/secret_leak_test.go`
- `internal/routes/console_release_test.go`
- `internal/routes/route_access_matrix_test.go`
- `internal/routes/session_revocation_test.go`
- `internal/routes/testdata/route_access.csv`
- `internal/routes/web_handlers.go`
- `internal/store/api_token_test.go`
- `internal/store/migrate_out_test.go`
- `internal/store/migrations_runner_test.go`
- `internal/store/mssql_integration_test.go`
- `internal/store/mssql_user_session_test.go`
- `internal/store/nowvalue.go`
- `internal/store/password_policy_test.go`
- `internal/store/upgrade_matrix_test.go`
- `internal/testutil/testutil.go`
- `internal/store/configuration_model.go`
- `internal/api/configuration_upload_test.go`
- `internal/api/configuration_model_update_test.go`
- `internal/store/mof_sha256_test.go`
- `internal/store/rollout_query_count_test.go`
