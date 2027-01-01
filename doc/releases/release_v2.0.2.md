# Release v2.0.2

Date: 2026-12-30

This version follows 2.0.0. **2.0.1 was not published: 2.0.2 contains all its changes**, which are in [its own note](https://github.com/openinfraops/powershell-dsc-pullserver/blob/main/doc/releases/release_v2.0.1.md). They correct mostly the deployment rings, the modules and the SAML sign-in.

2.0.2 adds corrections for the pre-enrolment, the nodes whose certificate changes, the global pause and `/health`, a rollout monitor whose cost no longer depends on the size of the fleet, and tests of the whole DSC protocol. **Read "Coming from 2.0.0", "API changes" and "Upgrade" before you update.**

## Coming from 2.0.0

These changes of 2.0.1 need your attention. The [note of 2.0.1](https://github.com/openinfraops/powershell-dsc-pullserver/blob/main/doc/releases/release_v2.0.1.md) gives the details, the other API changes and the known issues.

- **Back up the database first.** 2.0.0 refuses to start on a database that 2.0.2 has migrated. The first start can take longer on a large database, because it creates indexes: do not stop the server.
- **SAML**: expired metadata of the identity provider is now refused. Look for `validUntil` in the metadata before the update, and keep a local administrator account. SAML sessions are refused at the first start until the metadata is downloaded.
- **Frozen rings**: a ring that was frozen while its gate was disabled is really frozen after the update. Unfreeze it before if you do not want that.
- **Breaking.** `GET /api/v1/configuration_models` no longer returns the MOFs by default. A backup script that reads `mof_file` in the list finds nothing, without an error.
- **Breaking.** `POST /api/v1/agents/{id}/recompile` answers `409` when no configuration repository is set, instead of `202`.
- **Breaking.** Uploads of modules and configurations are checked, and answer `400` for a file that is not valid. A module that a current configuration needs can no longer be deleted (`409`).
- **Modules already stored**: some can have a wrong version, which the update does not correct. Compare the Modules page with the original manifests.
- **`GET /metrics`**: `dsc_http_responses_total` has one line for each HTTP code. A query without a filter on `code` now counts every response.

Four known issues of the note of 2.0.1 are corrected here: #15, #79, #118 and #138.

## API changes

- **Breaking** (#146). `POST /api/v1/users/{id}/active` now returns `400` when the `active` query parameter is missing, empty, or unrecognized. Send `true` or `1` to activate, or `false` or `0` to deactivate. The words are case-insensitive. Success returns `204`. Attempting to deactivate the last active administrator returns `409`.
- **Breaking** (#79). `GET /health` returns `503` when `status` is `degraded` or `unavailable`. It always returned `200`. The JSON has the same fields, but `db.error` is now a fixed text.
- **Breaking** (#140). `PUT /api/v1/dsc/settings` no longer ends the global pause. A script that ends it must use `PUT /api/v1/rollout/pause` with `{"paused": false}`, where `paused` is now mandatory (`400` without it).
- **Breaking.** `POST /api/v1/agents/preenroll` answers `409` when an active node already has this name. A script that pre-enrols its whole inventory at each run must accept this answer. To enrol another machine with the name, move the node to the trash first. The name is now stored without the spaces around it, and a name made of spaces only is refused with `400`.
- `GET /api/v1/dsc/settings` and `GET /api/v1/rollout` answer `500` when the global pause cannot be read, instead of "not paused" (#140).
- New DSC setting `reenroll_trashed_nodes`, off by default (#138). A `PUT` without it keeps its value.
- `POST /api/v1/agents/{id}/recompile` answers `409` when the node is a pre-enrolment whose name is held by an active node, and marks nothing. The bulk route compiles the other nodes and names the refused ones in `errors`; a ring synchronisation leaves them out.

## Upgrade

**Import the Zabbix template again before you update the server** (#79). The former one does not accept the code `503` of `/health`: its trigger on the health of the server would not fire when the database is down.

**Check what reads `GET /health`** (#79). A load balancer now takes the server out when its database cannot be read. If a container or a supervisor restarts the server on a bad code, it will now restart it during a failure of the database.

**Check your scripts that call `POST /api/v1/users/{id}/active`** (#146). A script that left `active` out to deactivate an account must now send `active=0`. Without it, the server answers `400` and the account stays active. The console already sends the right value.

**Check your scripts that end the global pause or pre-enrol nodes** (#140). See the breaking changes above.

## Changes

### Global pause

A script that read the DSC settings, then saved them back, ended a global pause that an administrator had started in between. Saving the settings can now start the pause, never end it: the other settings are saved and the pause stays. The button of the console does not change. A pause started from the settings is now in the audit (#140).

### A node in the trash that is pre-enrolled again

A node was deleted, then pre-enrolled again, for example by `terraform destroy` then `apply`. The machine registered with the `agent_id` that it kept: the server answered `200`, but the node stayed in the trash and its pre-enrolment waited forever. The new setting **Enrol again a node of the trash that is pre-enrolled**, on the page DSC Settings, decides (#138):

- **off** (default): the registration is refused with `403`, and the reason is in the audit and in the log;
- **on**: the node starts again with the tags of its new pre-enrolment. The re-registration policy still applies to another certificate.

See [Security](../dscpull/security.md#a-node-in-the-trash-that-is-pre-enrolled-again). Migration `0012_v2_0_2_reenroll_trashed` adds the setting.

### Health of the server

`/health` always answered `200`, even without a database, so a load balancer kept sending requests to a server that could not work. The code now follows the status, and a database that does not answer within 2 seconds counts as unreachable. The answer also showed the raw error of the database, which can name the server, the database or the account, to anyone. This detail is now only in the log, once a minute at most (#79).

### User activation

Previously, an omitted or mistyped `active` value could deactivate a user and end their console sessions. The server now rejects these requests before changing the account.

### Pre-enrolment with the name of an active node

**Security.** The name of an active node can no longer be pre-enrolled: the API and the console refuse it. A pre-enrolment that is already stored with such a name is ignored when a machine registers, and the re-registration policy of the active node decides. Before, this machine was accepted whatever the policy. **Check your pre-enrolments before the update**: delete those that have the name of an active node.

A pre-enrolment could wait with the name of a node that is already active, for example when a script pre-enrols its whole inventory at each run. Both were compiled under the same name, and the active node could get the MOF of the pre-enrolment, without its credentials. On Linux, two names that differ by case stopped the whole import. Now only the active node is compiled. A complete synchronisation says it in one line of the log, with the number of pre-enrolments left out and the first names (#139).

Recomputing such a pre-enrolment answered `202` and never finished, because nothing was compiled; it now answers `409` with the reason. A bulk recompilation compiles the other nodes and names the refused one in `errors`; a ring synchronisation leaves it out. Its `needs_recompile` mark does not change.

### Pre-enrolment that cannot be read

When the database failed while the server looked for the pre-enrolment of a new node, the node was accepted without its tags. The server now answers `500` and stores nothing, so the next registration of the node finds its pre-enrolment.

### Credentials of a pre-enrolled node

The certificate of a pre-enrolled node is only known when it registers. Its configuration, compiled before, had no credentials, and the node kept it until the next commit. The registration now compiles the node again for its certificate, even when `compile_configuration_on_node_registration` is off. Without a configuration repository, the node stays marked "recompute needed" and the log says it (#137).

**In a ring with a manual approval**, this first MOF does not cancel the approval: the node joins the ring with it. Its next version needs an approval, as for the other nodes. If the compilation fails and is started again later, the approval can be lost. A forced opening is for one exact version: it ends when this MOF changes the version of the ring.

The password is the one of the last imported commit, even when the approval was given before: the MOF of a pre-enrolled node has no credentials, so the import of a commit that only changes a password shows no change.

### New certificate while the ring is closed

A new certificate encrypts a version again, it does not publish one (#118).

- **The ring is closed**, frozen, paused or waits for an approval: the node now gets the version that it already runs, encrypted for its new certificate. Before, it kept a MOF that it could not read any more. It gets the target when the ring opens. The other nodes get nothing.
- **The ring was approved**: the new certificate of a node no longer cancels the approval.
- **An old version was restored in the console**: the node keeps it. Before, the server compiled the last imported commit, so the node could get the version that the administrator had just withdrawn.

This needs a version that comes from the configuration repository, whose target has the same known commit and the same content, or whose commit can be compiled again. In the other cases, the node waits for its ring as before, and the log says why. See [Configuration repository](../dscpull/configuration-repo.md#a-new-certificate-while-the-ring-is-closed).

The compilation of a single node now stops when the tags, the properties, the configurations or the certificate of the node cannot be read. Before, a MOF without them was published. The node stays marked "recompute needed".

Known limits: a forced opening still ends when a node changes its certificate, and a ring that depends on this one can close until the node has reported its new MOF. A tag or a property that only changes a password, in the same commit, is not seen as a change: see the same page.

**Migration** `0011_v2_0_2_reencrypted_version` adds three columns to `agents`.

### Tests of the DSC protocol

New tests send the requests of a node through the real DSC routes, with a client certificate, and check the whole answer: code, headers and body. They run on SQLite and on SQL Server at each pull request, and cover every operation, the whole cycle of a node, and the refusal of the versions 1.0 and 1.1 (#151 to #159). The server itself does not change.

The page [MS-DSCPM Protocol Implementation Status](../dscpull/protocol-implementation.md) now names the tests of each part of the protocol, and the CI checks it (#152, #160). The page was wrong on some points:

- `GetConfiguration` 1.0 / 1.1 is refused; it is not served like 2.0;
- the server does not read `ConfigurationId`, nor the request headers `AgentId` and `ConfigurationName`;
- the certificate of another node gets `403`, not `401`. A certificate that no node has gets `401`.

### SQL Server: dates of the certificates with a French login

SQL Server reads a date written as text with the language of the login. With a login whose date format is `dmy`, such as French, the end date of a node certificate was read wrong, without an error: a day after the 12th was ignored, and for the other days the day and the month were swapped. The counters of expired and expiring certificates, the filter "certificates at risk" of the Nodes page and the CSV export were wrong. They no longer depend on the language of the login. The stored dates were right: there is nothing to correct in the database.

`migrate --check` never showed its warning about the date format, because its query failed. It now warns when the login puts the day before the month.

The CI also runs the SQL Server tests with a French login.

### Rollout monitor: one read of the fleet per pass

A pass of the rollout monitor reads the fleet once, with a fixed number of queries, instead of reading each node again for each ring (#163, for #15). Every node is now refreshed at each pass, so the setting `rollout_membership_refresh_batch` has no effect any more. The API still accepts it.

The cost of a pass no longer depends on the number of nodes, also for the rings with an approval. The new workflow `load.yml` checks it on SQLite and SQL Server every week, on demand, and on the pull requests that change the rollout (#15).

This snapshot gives the same decisions as a live read (#165):

- a ring forced open during a pass, for a version published during the same pass, stays open;
- on SQL Server, the monitor and the API compute the same version for a ring whose nodes have several configurations;
- a checksum that cannot be read once no longer makes its node look like a node without a configuration;
- a change made during a pass makes its decisions outdated: the next request of a node evaluates its ring again;
- a node that an administrator puts in another ring or in quarantine during a pass stays there, whatever the moment.

## Contributors

Thank you to [@Phoenix0531-sudo](https://github.com/Phoenix0531-sudo), who corrected the activation of the users in this version (#162).

2.0.2 is also the first published version with the work of the contributors of 2.0.1. Thank you to:

- [@Anshieee](https://github.com/Anshieee): #87, #88, #89, #91, #92
- [@kaz004](https://github.com/kaz004): #96
- [@MohitXCode](https://github.com/MohitXCode): #73
- [@sarthakshetty94](https://github.com/sarthakshetty94): #135

And thank you to everyone who opened an issue or tested a candidate.

## Impacted files

- `internal/api/user_api.go`
- `internal/api/user_api_active_test.go`
- `doc/APIv1.md`
- `.github/workflows/load.yml`
- `internal/api/dsc_settings_api.go`
- `internal/store/rollout_load_test.go`
- `doc/DatabaseSchema.md`
- `doc/RELEASING.md`
- `doc/dscpull/rollout.md`
- `internal/api/agent_datatable.go`
- `internal/api/certificate_dates_test.go`
- `internal/store/migrate_check.go`
- `internal/store/mssql_integration_test.go`
- `internal/store/mssql_login_language_test.go`
- `doc/installation.md`
- `doc/Integrations.md`
- `internal/store/groups.go`
- `internal/store/rollout.go`
- `internal/store/rollout_membership_snapshot.go`
- `internal/store/rollout_issue15_load_test.go`
- `internal/store/rollout_snapshot_test.go`
- `.github/workflows/ci.yml`
- `internal/routes/dsc_protocol_test.go`
- `internal/routes/dsc_protocol_register_test.go`
- `internal/api/agent_recompile_api.go`
- `internal/api/agent_recompile_api_test.go`
- `internal/api/agent_bulk_api.go`
- `internal/api/groups_api.go`
- `internal/dsc/agent_config_compile.go`
- `internal/dsc/agent_config_compile_test.go`
- `internal/dsc/pre_enrolment_compile_test.go`
- `internal/dsc/pre_enrolment_register_test.go`
- `internal/dsc/pre_enrolment_error_test.go`
- `internal/dsc/pre_enrolment_unreadable_test.go`
- `internal/dsc/trashed_reenrol.go`
- `internal/dsc/register.go`
- `internal/dsc/certificate_reencrypt.go`
- `internal/dsc/certificate_reencrypt_test.go`
- `internal/dsc/certificate_reencrypt_gate_test.go`
- `internal/dsc/certificate_target_test.go`
- `internal/store/agent_tags.go`
- `internal/store/approval_carry_test.go`
- `doc/dscpull/configuration-repo.md`
- `internal/dsc/configuration_content.go`
- `internal/dsc/getdscaction_node.go`
- `internal/dsc/pre_enrolment_approval_test.go`
- `internal/store/approval_move.go`
- `internal/store/approval_move_test.go`
- `internal/store/configuration_in_use.go`
- `internal/store/configuration_model_sync.go`
- `internal/store/migrations/0011_v2_0_2_reencrypted_version.mssql.sql`
- `internal/store/migrations/0011_v2_0_2_reencrypted_version.sqlite.sql`
- `internal/store/migrations_runner.go`
- `internal/store/reencrypted_version.go`
- `internal/store/migrations/0012_v2_0_2_reenroll_trashed.mssql.sql`
- `internal/store/migrations/0012_v2_0_2_reenroll_trashed.sqlite.sql`
- `internal/store/reenroll_trashed_nodes.go`
- `internal/routes/dsc_protocol_*_test.go`
- `doc/dscpull/protocol-implementation.md`
- `doc/dscpull/security.md`
- `cmd/go-dsc-pull/dsc_certificate_test.go`
- `SECURITY.md`
- `doc/dsc-protocol-spec/README.md`
- `doc/dsc-protocol-spec/getconfiguration.md`
- `CONTRIBUTING.md`
- `internal/store/pre_enrolment.go`
- `internal/api/agent_preenroll_api.go`
- `internal/api/agent_preenroll_active_test.go`
- `internal/dsc/pre_enrolment_active_test.go`
- `doc/dscpull/registration.md`
- `internal/api/dsc_settings_pause_test.go`
- `internal/api/rollout_api.go`
- `internal/routes/console_release_test.go`
- `internal/store/rolloutstore.go`
- `internal/dsc/trashed_reenrol_test.go`
- `internal/routes/dsc_settings_trashed_test.go`
- `internal/assets/templates/dsc_settings.tmpl`
- `internal/assets/web/dsc_settings.js`
- `frontend-tests/dsc_settings.test.js`
- `doc/Audit.md`
- `doc/webui/storage.md`
- `internal/store/configuration_nodes.go`
- `internal/store/configuration_nodes_pre_enrolment_test.go`
- `internal/testutil/mssql.go`
- `internal/testutil/testutil.go`
- `internal/api/health_api.go`
- `internal/api/monitoring_test.go`
- `internal/store/monitoring.go`
- `contrib/zabbix/zabbix_template.yml`
- `doc/dscpull/configuration.md`
- `doc/releases/release_v2.0.2.md`
- `doc/README.md`
- `README.md`
- `ROADMAP.md`
