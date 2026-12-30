# Release v2.0.1

Date: 2026-12-29 (not published)

> **2.0.1 was not published.** All its changes are in [2.0.2](release_v2.0.2.md): install that version. Where this note says "2.0.1", read "2.0.2".

Fixes for 2.0.0, mostly in the deployment rings, the modules and the SAML sign-in. It also adds a way
to stop a synchronisation, an identifier of the nodes that never changes, and an option to release the
rings from the console only. **Read "API changes" and "Upgrade" before you update**: the list of the
configurations no longer returns the MOFs, and expired SAML metadata is refused.

## API changes

- `POST /api/v1/modules/upload` reads the version in the manifest at the root of the archive, for a
  `.zip` too, and answers `400` when it is not made of two to four numbers. A `.zip` without a
  `.psd1` at the root takes its version from its file name, such as `Name_1.2.zip`.
- A `.zip` is now checked like a `.nupkg`: unsafe paths are refused, and it can have up to 1000
  entries, 20 MiB per file and 64 MiB once decompressed. A larger one was accepted before.
- `DELETE /api/v1/modules/delete` answers `409` when a current configuration still needs the
  module.
- `POST /api/v1/configuration_models` answers `400` when the file is empty or is not a compiled
  configuration.
- `GET /api/v1/modules/{name}` compares the numbers of the versions, by default and with
  `?latest=1`: `10.0.0` wins over `9.1.0`. A version that cannot be read is skipped. A request
  for an exact version is unchanged.
- `PUT /api/v1/configuration_models/{id}` keeps the previous MOF as an old version, and the `id`
  stays the one of the current version. The field `uploaded_by` is ignored: the author is the
  authenticated user. It answers `400` when the file is missing or is not a compiled
  configuration, `404` when the `id` does not exist, and `409` when the `id` is an old version or
  when another configuration has the new name.
- `DELETE /api/v1/configuration_models` answers `403` for one more reason: a node still runs this
  version, even an old one, or has its name and no link.
- *Additive:* the `deployment` object of the nodes has `target_commit`, `served_commit` and
  `applied_commit`.
- **Security: `GET /api/v1/configuration_models` no longer returns the MOFs by default.** One request
  of any signed-in user could overload the server and its database. The field `mof_file` is absent,
  with `current=1` too. To get it, add `content=1` and a `limit` of 50 at most, then use `offset` for
  the next ones, or read one MOF with `/{id}` or `/{id}/download`. `current=1` now gives `mof_sha256`.
- `GET /api/v1/configuration_models/{id}` answers `500` when the read fails, instead of `404`.
- `POST /api/v1/agents/{id}/recompile` answers `409` when no configuration repository is set. It
  answered `202` and compiled nothing. The bulk route counts these nodes as failed.
- *Additive:* `POST /api/v1/scheduler/configuration-repo/stop` stops the synchronisation that is
  running, and `GET /api/v1/scheduler/tasks` gives `can_stop` and `stopping` for each task. A run
  that was stopped has the status `cancelled`.
- *Additive:* `GET /api/v1/agents`, `GET /api/v1/agents/{id}` and `POST /api/v1/agents/preenroll`
  give `internal_dsc_id`, an identifier of the node that never changes.
- *Additive:* `GET` and `PUT /api/v1/dsc/settings` have `rollout_console_only`, off by default. When
  it is on, the routes that release a ring, or change a group, a rule, an account or the SAML
  settings, answer `403` to an API token.
- *Additive:* `GET /api/v1/users` gives the number of active API tokens of each user, in
  `active_api_tokens`.
- *Additive:* `GET` and `PUT /api/v1/saml/config` have three optional fields:
  `idp_metadata_mode`, `idp_metadata_file` and `idp_metadata_max_age_days`. A `PUT` without one of
  them keeps its value.
- *Additive:* `GET /api/v1/saml/config` gives the state of the metadata of the IdP in
  `idp_metadata_status`, with its end date and those of the certificates: the signing
  ones of the provider and the one of this server, with the number of days left.

`GET /metrics` is outside `/api/v1`, but its output changes too: `dsc_http_responses_total` now
has one line per HTTP code returned, instead of `401` and `403` only, and the `dsc_saml_*` lines are new. A query that sums this
metric without a filter on `code` now counts every response.

## Upgrade

**Check the versions of the modules already stored** (#71): they do not change. Compare the Modules
page with the original manifests. When a version is wrong, upload the module again with 2.0.1, then
delete the wrong version. Keep a copy of the archive first.

**If you use SAML, open the metadata URL of your provider and look for `validUntil`.** If this date
is over, 2.0.0 still accepts the sign-ins, but 2.0.1 will not. Correct the provider first, and keep
a local administrator account.

**The SAML sessions are refused for a moment at the first start of 2.0.1**, until the metadata of the
provider is downloaded: there is no local copy yet. They work again as soon as it is.

**Let the service account write in the folder of `config.json`** if you use SAML: the local copy is
kept there. Without this right, SAML stays closed after a restart while the provider does not answer.
See "Windows Deployment Best Practices" in `doc/installation.md`.

**Check your frozen rings** (#38). A ring whose gate is disabled, and that somebody froze in the past,
is still served by 2.0.0. It will really be frozen after the update: unfreeze it before if you do
not want that. The page Deployment rings shows the frozen rings.

**Check your scripts that list the configurations** (#84). The API answers `200` as before, but
without the MOFs: a script that reads `mof_file` in the list, for a backup for example, finds
nothing and gets no error. For a complete backup, read the list, then each version with `/{id}`. The
PowerShell command `Get-DSCPullServerConfiguration -IncludeContent` does this.

**The first start can take longer on a large database**: migration `0008_v2_0_1_status_indexes`
creates indexes on the reports. Do not stop the server while it runs.
Migration `0009_v2_0_1_node_identity` gives an `internal_dsc_id` to each node, and
`0010_v2_0_1_console_release` adds the setting `rollout_console_only`.
Migration `0007_v2_0_1_mof_commit` adds the column `source_commit` to `configuration_model`.
Migration `0006_v2_0_1` only records the version `2.0.1`. As with every migration,
the 2.0.0 binary refuses to start on a database upgraded to 2.0.1. **Back up the database before
the upgrade**: you need that copy to go back to 2.0.0.

## Known limit: one configuration per node with the rings

The deployment rings follow only one configuration per node: the first one in alphabetical order
([#37](https://github.com/openinfraops/powershell-dsc-pullserver/issues/37)). A new version of another
one is not validated ring after ring. A server that links one configuration to each node is not
concerned. This query on the database gives the nodes concerned:

```sql
SELECT agent_id, COUNT(*) FROM agent_configurations
GROUP BY agent_id HAVING COUNT(*) > 1;
```

See "One configuration per node" in `doc/dscpull/rollout.md`.

## Known issues

**Deployment rings**

- Only the first configuration of a node goes through the gates: see the section above ([#37](https://github.com/openinfraops/powershell-dsc-pullserver/issues/37)).
- When some nodes fail to compile, the others are still published. If the failure is in an
  upstream ring, the next ring can get a version that the upstream ring never received
  ([#56](https://github.com/openinfraops/powershell-dsc-pullserver/issues/56)).
- A node whose certificate changed while its ring is closed keeps a configuration encrypted for the
  old one, until the ring opens ([#118](https://github.com/openinfraops/powershell-dsc-pullserver/issues/118)).
  Approve or force the ring if the node no longer has its old key.
- A new node can close the next rings before it could report
  ([#39](https://github.com/openinfraops/powershell-dsc-pullserver/issues/39)).
- An empty ring that is closed can block the orphaned nodes
  ([#12](https://github.com/openinfraops/powershell-dsc-pullserver/issues/12)), and the console can show
  another gate state than the one that the nodes get
  ([#42](https://github.com/openinfraops/powershell-dsc-pullserver/issues/42)).
- The field `missing_nodes` of a gate is always empty. The names of the late nodes are in the reason
  ([#43](https://github.com/openinfraops/powershell-dsc-pullserver/issues/43)).
- With PowerShell 7, an unrelated commit can publish a new version of configurations that did not
  change ([#70](https://github.com/openinfraops/powershell-dsc-pullserver/issues/70)). Their nodes download again
  and the rings start a new deployment.
- The rollout monitor runs many queries per node
  ([#15](https://github.com/openinfraops/powershell-dsc-pullserver/issues/15)). On a large fleet, check that a
  pass stays well under a minute.

**Operations**

- A node removed from the Git repository keeps its last configuration, and still receives it
  ([#64](https://github.com/openinfraops/powershell-dsc-pullserver/issues/64)).
- `GET /health` answers `200` even when the database cannot be reached
  ([#79](https://github.com/openinfraops/powershell-dsc-pullserver/issues/79)). A load balancer has to read
  `status` in the answer, as the Zabbix template does.
- A node that had registered, then was deleted and pre-enrolled again, stays in the trash when the machine
  registers with the same `agent_id`, for example after a `terraform destroy` followed by an `apply`
  ([#138](https://github.com/openinfraops/powershell-dsc-pullserver/issues/138)). Restore the node from
  the trash instead, or purge it before the machine registers again.

## Planned for 2.0.3: API tokens will expire

Nothing changes in 2.0.1. From 2.0.3, **every API token will have an expiry date**
([#75](https://github.com/openinfraops/powershell-dsc-pullserver/issues/75)). A script or a
monitoring tool that uses a token will stop working one day if nobody renews it.

- The tokens that already exist will go on working after the update to 2.0.3. Their lifetime will
  start on that day, not on the day they were created.
- An expired token will be refused with a `401`, on `/metrics` too. The separate setting
  `metrics_token` is not concerned.
- To renew a token, create another one, change it where it is used, then revoke the old one.

You can prepare now: list where your tokens are used (Zabbix, Terraform, PowerShell, scripts), and
revoke those you no longer need on your profile page.

After the sign-in, the console opens a window (#76) for each user who has an active token, with the
labels of these tokens. The administrators also see the other accounts that have active tokens,
because nobody signs in with a service account. "Do not show again" is remembered in the browser.

## Changes

- **The version of an uploaded module is the right one** (#71, #96, thanks to @kaz004). The server
  could take the version of a dependency, or keep a comment in it, and the nodes then received a
  `404`. A manifest in UTF-16 is accepted. So are the archives made by Windows PowerShell 5.1, with
  `\` in their paths, and by `tar`, with `./`.
- **An upload that fails is no longer announced as a success** (#59). When the database refused a
  module, the server answered `200` and wrote an audit entry. It now answers `500`, and logs the
  reason.
- **A click on "Run" is no longer lost.** The Scheduler page draws its table again every
  second. A click was ignored when the button was replaced between the press and the release
  of the mouse. The table is now drawn only when something changed, and never during a click.
- **A running synchronisation can be stopped** (#95). On the Scheduler page, "Stop" replaces "Run" for
  an administrator while the server reads the Git repository or compiles. Nothing is published, and
  the next synchronisation compiles the commit again. A compilation that lasts too long is now
  ended with all the processes that it started.
- **With deployment rings, a node compiled alone no longer gets a commit that no ring validated**
  (#53). After a change of its certificate or of its tags, or with "Recompute configuration", a node
  was compiled from the latest pushed commit. It is now compiled from the last commit that the
  synchronisation imported. Without rings, nothing changes. When the periodic synchronisation is
  off, press "Run" on the Scheduler page to publish a commit.
- **A crash no longer leaves half of `config.json`** (#10). When the Scheduler or SAML page is saved,
  the server writes a new file, then puts it in place of the old one, with the same access rights
  (on Windows too). If the service account cannot write in the folder, the file is written in place
  as before, with a warning in the log. The file is no longer read again at each request made with
  an API token.
- **A download during an import no longer gets a version that the ring does not allow** (#54). The
  server checked the ring, then read the MOF: a version published in between was served without
  any check. The MOF is now read first, and the ring is checked again when a new version arrives.
- **A node in maintenance never gets a new version** (#41). It was told that nothing changed, but it
  received the new MOF when it asked for it, for example when the maintenance started between its
  two requests. It now gets the version that it already runs. Its reports and its modules are
  handled as before. See "Maintenance of a node" in `doc/webui/nodes.md`.
- **The first download of a new node is recorded** (#40). The approval of a ring could be undone
  although a new node had received the version, and the failure of this node did not always count
  for the automatic freeze. The page of the node also showed "none" as the version served.
- **A manual freeze and the global pause stop every ring** (#38). They had no effect on a ring whose
  gate is disabled, although the freeze was accepted. Such a frozen ring now also holds the rings
  that depend on it, and the orphaned nodes.
- **A read error no longer approves a ring by itself** (#55). When the server could not read the
  configuration of a late node, it took the node for one without a configuration, found nothing to
  deploy, and opened a manual ring without an administrator. The ring now stays closed.
- **A read error no longer opens a ring that froze by itself.** When the server could not read the
  version of a configuration, it did not count the nodes that failed on it. The ring could open
  until the next evaluation, and give the faulty version to its other nodes.
- **The page of a node shows the commit that it runs** (#117), next to Target, Served and Applied. A
  MOF sent by hand has no commit. For the MOFs that already exist, the commit appears when the
  synchronisation compiles them again.
- **"Recompute configuration" really compiles** (#7). By default the server compiled nothing, but it
  answered that the configuration was recomputed, and the node lost its mark. A request of an
  administrator, for one node, several nodes or a group, now compiles whatever the setting
  `compile_configuration_on_node_registration` is. When nothing was compiled, the node stays
  marked.
- **A module still in use can no longer be deleted** (#72, #89, thanks to @Anshieee). The server
  names the configurations that need it. The name and the version of a module are read from
  the MOF whatever the order of its properties, which PowerShell 7 changes at each compilation.
  A configuration that names a module without a version protects every version of it, and a
  configuration renamed through the API of 2.0.0 protects its modules too.
- **An empty file or a text is no longer accepted as a MOF** (#69, #88, thanks to @Anshieee). It
  was published as the new version of the configuration, and the nodes could not apply it.
- **Fewer writes when the nodes contact the server** (#83, #92, thanks to @Anshieee). The date of
  the last use of a configuration is written at most once per hour, instead of at each contact.
- **The latest version of a module is right from 10.0.0** (#65, #73, thanks to @MohitXCode). The
  versions were sorted as text, so `9.1.0` came before `10.0.0`. The page of a configuration
  could then show a module as too old although the right version was on the server.
- **A pre-enrolled node no longer hides the silent nodes** (#68, #87, thanks to @Anshieee). The
  metric `dsc_last_report_age_seconds` fell to 0 as soon as one node was pre-enrolled, and the
  Zabbix trigger "DSC node reports stale" could no longer fire.
- **The errors of the server appear in the metrics** (#80, #91, thanks to @Anshieee).
  `dsc_http_responses_total` gives every HTTP code returned. `401`, `403`, `500` and `503` are
  always present, even at 0, so that an alert can be written before the first error. The Zabbix
  template has a trigger for `500` and one for `503`: import it again to get them.
- **The server starts when the SAML identity provider is unreachable** (#61). A restart during an
  outage of the provider also stopped the distribution of the configurations. The nodes are now
  always served. Without metadata, SAML sign-in stays closed with a clear message. The same goes
  when the SP key or certificate cannot be loaded. An invalid setting still stops the startup.
- **The SP key and certificate are optional.** Without `sp_key_file` and `sp_cert_file`, SAML works and
  the provider cannot encrypt its answers.
- **Three modes for the metadata of the SAML provider** (`saml.idp_metadata_mode`):
  - `hybrid`, the default: the server starts at once with a local copy, `saml_idp_metadata.json`
    next to `config.json`, and downloads the metadata in the background. The copy has no limit of
    age, unless you set `saml.idp_metadata_max_age_days`.
  - `online`: only what the provider answers, nothing is kept on the disk.
  - `offline`: only the file given in `saml.idp_metadata_file`. The provider is never contacted,
    and no date is checked at startup.
- **A new certificate of the SAML provider is found without a restart.** The metadata is downloaded
  every day, and no longer only at startup. In the offline mode, the file must be replaced by hand.
  The log warns 30 days before the end of the last certificate. Metadata that nobody could sign in
  with, or that comes from another provider, never replaces the current one.
- **Zabbix follows the SAML sign-in and its certificates**: import the template again to get the days
  left of the certificate of the provider and of the server, and the alerts on them. The template
  also has an alert when the server does not answer at all: nothing reported it before.
- **The end date of the metadata of the SAML provider is checked** (`validUntil`), except in the
  offline mode. 2.0.0 ignored it. When the provider gives one, SAML sign-in closes at that date,
  until there is new metadata. Many providers, such as Entra ID, do not give one.
- **An update of a configuration through the API no longer loses the previous one** (#67). `PUT`
  replaced the MOF without a version or an audit entry, and recorded the author sent by the
  client. Without a `name`, it also emptied the name of the configuration, and the nodes no longer
  found it: send a new `PUT` to repair such a configuration. The console does not use this route:
  only your own scripts are concerned.
- **The rings can be released from the console only** (#103). A new setting, off by default, refuses to
  release a ring with an API token, or to change the groups, the accounts and the SAML settings. A
  token can still stop a deployment. It can also still move nodes to an open ring with their tags: read
  "Release from the console only" in `doc/dscpull/rollout.md` before you rely on it.
- **The global pause is no longer lost when the settings are saved at the same moment.** The page and
  the API wrote back every setting, with the value that they had read.
- **A pre-enrolled node is found whatever the case of its name.** On SQLite, `srv01` pre-enrolled and
  registered as `SRV01` gave two nodes, and the tags stayed on the first one. To replace a node that
  is still active, pre-enroll it with its name written the same way.
- **A pre-enrolled node that was deleted before it registered can be created again.** The API answered
  `200`, but the node stayed in the trash, and registered later without its tags. A `terraform destroy`
  followed by an `apply` did this. For a node that had already registered, see "Known issues"
  ([#138](https://github.com/openinfraops/powershell-dsc-pullserver/issues/138)).
- **The script of `migrate --out` works with `sqlcmd`.** `sqlcmd` turns off `QUOTED_IDENTIFIER`, and SQL
  Server then refuses an index of 2.0.0. The script now turns it on.
- **The Windows scripts no longer depend on the language of Windows.** They named the group
  `BUILTIN\Administrators`, which has another name on a French Windows for example.
- **Each node has an identifier that never changes** (#13), `internal_dsc_id`. `agent_id` changes when a
  pre-enrolled node registers, or when a node registers again. The Terraform provider needs it.
- **The rings are evaluated at once when a node enters or leaves maintenance** (#52), instead of at the
  next pass of the monitor.
- **`uninstall-windows.ps1 -KeepConfig` runs to the end** (#60). It stopped after the removal of the
  service, and left the installation folder and the registry keys.
- **The status of the nodes is computed faster** (#82). The list of the nodes and the dashboard read
  all the reports, and on SQLite all the MOFs too. On a test database with 200 nodes, 40,000 reports
  and 4,000 versions of 100 KB, the time went from about 160 ms to 16 ms. The page of a node no
  longer computes the status of the others. Not measured on SQL Server.
- **The list of the configurations no longer overloads the server** (#84). The API read every version
  of every MOF, and loaded them all in memory before it answered. Any signed-in user could ask for
  it. The MOFs are now left out, unless `content=1` asks for them, 50 at most per request.
- **Every version of a configuration can be deleted.** `DELETE` answered `500` when another
  version pointed to this one, for example after a synchronisation.
- **A MOF that a node uses can no longer be deleted**, neither by hand nor by the cleanup of the old
  versions. The cleanup, off by default, could take a configuration renamed through the API of
  2.0.0 for an old version. A version that a node still runs is now kept beyond
  `configuration_version_max_keep`.
- **The return codes of the API are documented** (#93), in `doc/APIv1.md`.
- **The documentation no longer uses the issue numbers of the previous repository** (#132, #135, thanks
  to @sarthakshetty94). They sent the reader to unrelated issues.

## Contributors

Thank you to the contributors of this version:

- [@Anshieee](https://github.com/Anshieee): #87, #88, #89, #91, #92
- [@kaz004](https://github.com/kaz004): #96
- [@MohitXCode](https://github.com/MohitXCode): #73
- [@sarthakshetty94](https://github.com/sarthakshetty94): #135

## Impacted files

- `contrib/zabbix/zabbix_template.yml`
- `doc/Integrations.md`
- `doc/dscpull/configuration.md`
- `doc/dscpull/security.md`
- `internal/api/module_upload.go`
- `internal/api/module_upload_test.go`
- `internal/api/module_manifest.go`
- `internal/api/module_manifest_test.go`
- `internal/api/module_fuzz_test.go`
- `doc/APIv1.md`
- `doc/Configuration.md`
- `doc/DatabaseSchema.md`
- `doc/README.md`
- `doc/SAML.md`
- `doc/releases/release_v2.0.1.md`
- `doc/webui/configurations.md`
- `doc/webui/authentication.md`
- `doc/webui/nodes.md`
- `doc/webui/storage.md`
- `.gitignore`
- `README.md`
- `SECURITY.md`
- `CONTRIBUTING.md`
- `.github/workflows/ci.yml`
- `doc/installation.md`
- `build/version.json`
- `cmd/go-dsc-pull/main.go`
- `doc/dscpull/configuration-repo.md`
- `doc/dscpull/rollout.md`
- `frontend-tests/deployment.test.js`
- `frontend-tests/login.test.js`
- `frontend-tests/scheduler.test.js`
- `frontend-tests/saml_config.test.js`
- `frontend-tests/token_notice.test.js`
- `internal/api/agent_bulk_api.go`
- `internal/api/agent_recompile_api.go`
- `internal/api/agent_recompile_api_test.go`
- `internal/api/agent_byid_api.go`
- `internal/api/configuration_model_api.go`
- `internal/api/configuration_model_list.go`
- `internal/api/configuration_model_list_test.go`
- `internal/api/configuration_model_modules.go`
- `internal/api/configuration_model_modules_test.go`
- `internal/api/configuration_model_update_test.go`
- `internal/api/configuration_model_upload_test.go`
- `internal/api/groups_api.go`
- `internal/api/metrics_api.go`
- `internal/api/module_delete.go`
- `internal/api/module_delete_test.go`
- `internal/api/module_list.go`
- `internal/api/module_list_test.go`
- `internal/api/monitoring_test.go`
- `internal/api/saml_config_api.go`
- `internal/api/saml_config_api_test.go`
- `internal/api/scheduler_config_api.go`
- `internal/app/saml_migration.go`
- `internal/api/user_admin_test.go`
- `internal/api/user_api.go`
- `internal/assets/templates/menu.tmpl`
- `internal/assets/templates/saml_config.tmpl`
- `internal/assets/web/deployment.js`
- `internal/assets/web/login.js`
- `internal/assets/web/saml_config.js`
- `internal/assets/web/scheduler_config.js`
- `internal/assets/web/token_notice.js`
- `internal/auth/saml.go`
- `internal/auth/saml_metadata.go`
- `internal/auth/saml_signin_test.go`
- `internal/auth/saml_startup_test.go`
- `internal/config/appconfig_types.go`
- `internal/config/configfile.go`
- `internal/config/configfile_test.go`
- `internal/config/configfile_unix.go`
- `internal/config/configfile_windows.go`
- `internal/config/configfile_windows_test.go`
- `internal/config/saml_mode.go`
- `internal/config/saml_mode_test.go`
- `internal/dsc/agent_config_compile.go`
- `internal/dsc/agent_config_compile_test.go`
- `internal/dsc/configuration_content.go`
- `internal/dsc/export_test.go`
- `internal/dsc/getdscaction_helpers.go`
- `internal/dsc/maintenance_content_test.go`
- `internal/dsc/registration_rollout_test.go`
- `internal/platform/monitor/monitor.go`
- `internal/routes/saml_single_use_test.go`
- `internal/routes/web_routes.go`
- `internal/schema/user.go`
- `internal/service/configuration_repo.go`
- `internal/service/configuration_repo_commit_test.go`
- `internal/service/configuration_repo_imported.go`
- `internal/store/configuration_in_use.go`
- `internal/store/configuration_model.go`
- `internal/store/configuration_model_cleanup.go`
- `internal/store/configuration_model_cleanup_test.go`
- `internal/store/configuration_model_list.go`
- `internal/store/configuration_model_list_test.go`
- `internal/store/rollout_query_count_test.go`
- `internal/store/configuration_model_sync.go`
- `internal/store/last_logon_test.go`
- `internal/store/db.go`
- `internal/store/configuration_model_sync_test.go`
- `internal/store/configuration_usage_test.go`
- `internal/store/deployment_status.go`
- `internal/store/deployment_status_test.go`
- `internal/store/migrate_out_test.go`
- `internal/store/migrations/0006_v2_0_1.mssql.sql`
- `internal/store/migrations/0006_v2_0_1.sqlite.sql`
- `internal/store/migrations/0007_v2_0_1_mof_commit.mssql.sql`
- `internal/store/migrations/0007_v2_0_1_mof_commit.sqlite.sql`
- `internal/store/migrations/0008_v2_0_1_status_indexes.mssql.sql`
- `internal/store/migrations/0008_v2_0_1_status_indexes.sqlite.sql`
- `internal/store/migrations_runner.go`
- `internal/store/migrations_runner_test.go`
- `internal/store/mof_sha256_test.go`
- `internal/store/monitoring.go`
- `internal/store/monitoring_test.go`
- `internal/store/mssql_integration_test.go`
- `internal/store/nodestore.go`
- `internal/store/rc3_engine_scenarios_test.go`
- `internal/store/rc3_review_test.go`
- `internal/store/rollout.go`
- `internal/store/rollout_rc6_test.go`
- `internal/store/upgrade_matrix_test.go`
- `internal/api/scheduler_run_test.go`
- `internal/app/main_tasks.go`
- `internal/routes/testdata/route_access.csv`
- `internal/service/process_tree_other.go`
- `internal/service/process_tree_windows.go`
- `internal/service/scheduler.go`
- `internal/service/task_slot.go`
- `internal/service/task_slot_test.go`
- `internal/service/task_stop.go`
- `internal/service/task_stop_test.go`
- `internal/store/scheduler_history.go`
- `doc/Audit.md`
- `powershell/DSCPullServer/DSCPullServer.psm1`
- `frontend-tests/dsc_settings.test.js`
- `internal/api/agent_api.go`
- `internal/api/agent_maintenance_api.go`
- `internal/api/agent_maintenance_test.go`
- `internal/api/agent_preenroll_api.go`
- `internal/api/dsc_settings_api.go`
- `internal/api/rollout_api.go`
- `internal/assets/templates/dsc_settings.tmpl`
- `internal/assets/web/dsc_settings.js`
- `internal/auth/session.go`
- `internal/dsc/dsc_integration_test.go`
- `internal/dsc/register.go`
- `internal/dsc/register_test.go`
- `internal/dsc/registration_identity_test.go`
- `internal/dsc/reregistration_policy_test.go`
- `internal/schema/agent.go`
- `internal/testutil/testutil.go`
- `scripts/tests/Windows-Service.Tests.ps1`
- `scripts/uninstall-windows.ps1`
- `internal/api/console_release.go`
- `internal/routes/console_release_test.go`
- `internal/store/migrations/0009_v2_0_1_node_identity.mssql.sql`
- `internal/store/migrations/0009_v2_0_1_node_identity.sqlite.sql`
- `internal/store/migrations/0010_v2_0_1_console_release.mssql.sql`
- `internal/store/migrations/0010_v2_0_1_console_release.sqlite.sql`
- `internal/store/node_identity_test.go`
- `internal/store/rollout_console_only.go`
- `internal/store/rollout_console_only_test.go`
- `.github/workflows/release.yml`
- `internal/store/migrate_out.go`
- `scripts/install-windows.ps1`
- `scripts/update-windows.ps1`
- `internal/routes/node_lifecycle_test.go`
- `internal/api/powershell_module_test.go`
- `internal/store/pre_enrolment.go`
- `internal/store/pre_enrolment_test.go`
- `cmd/go-dsc-pull/main_test.go`
- `cmd/go-dsc-pull/shutdown.go`
- `internal/api/agent_persistent_api.go`
- `internal/api/agent_rotate_cert_api.go`
- `internal/api/audit_export_test.go`
- `internal/api/configuration_model_revert.go`
- `internal/api/dsc_settings_persistent_rule_test.go`
- `internal/assets/web/node.js`
- `internal/dsc/certificate_rotation_test.go`
- `internal/dsc/module_download.go`
- `internal/dsc/reregistration_admin_test.go`
- `internal/dsc/reregistration_policy.go`
- `internal/service/service_windows_test.go`
- `internal/store/agent_persistent.go`
- `internal/store/cert_test.go`
- `internal/store/dsc_settings.go`
- `internal/store/dsc_settings_test.go`
- `internal/store/schema.sql`
