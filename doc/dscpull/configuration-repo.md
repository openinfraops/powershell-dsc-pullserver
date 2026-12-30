# Configuration Repository (Git) & Scheduler

This page describes how the DSC Pull Server syncs a **Git-backed configuration repository**, compiles it into MOF files, and imports them into the configuration model store. These settings are **stored in the database** (`configuration_repo_settings`) and managed from the **Scheduler page** (`/web/scheduler`, admin only for changes) or the admin API — they are **not** edited in `config.json`.

> The `configuration_repo_*` keys that exist in `config.json` are a **legacy migration source only**. On first startup they are read once into the `configuration_repo_settings` table (`legacy_imported`), after which the Scheduler page is the source of truth.

---

## Endpoints

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/v1/scheduler/config` | Read the scheduler + configuration-repo settings (admin) |
| `PUT` | `/api/v1/scheduler/config` | Save the scheduler + configuration-repo settings (admin) |
| `POST` | `/api/v1/scheduler/configuration-repo/run` | Start a manual sync + compile in the background (admin). Answers `202`, or `409` when a sync is already running |
| `POST` | `/api/v1/scheduler/configuration-repo/stop` | Stop the sync that is running (admin, 2.0.1). Answers `202`, or `409` when there is nothing to stop |
| `GET` | `/api/v1/scheduler/tasks` | List scheduled background tasks (read-only, any authenticated user) |
| `GET` | `/api/v1/scheduler/tasks/{task}/history` | Task execution history (read-only, any authenticated user) |
| `POST` | `/api/v1/scheduler/index-maintenance/run` | Trigger a manual index optimization (admin). SQLite: `PRAGMA optimize` + `REINDEX` (and `VACUUM` if `index_maintenance_vacuum` is set); MSSQL: online `REORGANIZE`. |
| `POST` | `/api/v1/scheduler/ephemeral-node-cleanup/run` | Trigger a manual trash (soft-delete) of inactive non-persistent nodes (admin). Nodes are soft-deleted when they have not communicated for `ephemeral_node_inactive_days`; the definitive purge stays with the `agent_purge` task. |

Web UI: the Scheduler page lives on **`/web/scheduler`** (any authenticated user). The task list and history are read-only; **modifying** the settings (and manual task execution) requires the admin role. The `GET`/`PUT /api/v1/scheduler/config` endpoints remain admin-only because the configuration may contain secrets.

![Scheduler task list showing status, run history, configuration, and manual run actions](../img/dsc_console_scheduler.png)

---

## Settings

| Key | Type | Default | Description |
|---|---|---|---|
| `enable_configuration_repo_sync` | bool | `false` | Enable the scheduled repository sync. |
| `configuration_repo_url` | string | `""` | Git repository URL (HTTPS). Used with optional credentials below. |
| `configuration_repo_branch` | string | `"main"` | Branch to sync. |
| `configuration_repo_directory` | string | `"data/configuration-repository"` | Local directory where the repository is checked out. |
| `configuration_compiler_script` | string | `"scripts/Compile-Configurations.ps1"` | Compiler script (relative to the checkout root) that produces `.mof` files. |
| `configuration_powershell_executable` | string | `"pwsh"` | PowerShell executable used to run the compiler script (`pwsh` default; Windows PowerShell 5.1 via `powershell.exe` also works). |
| `configuration_repo_username` | string | `""` | Git username (optional). |
| `configuration_repo_password` | string | `""` | Git password / personal access token (optional). |
| `configuration_repo_sync_interval_mins` | int | `60` | Scheduled sync interval, in minutes. |
| `compile_configuration_on_node_registration` | bool | `false` | Also compile and import when a **new node registers** (in addition to the scheduled sync), leaves the quarantine or comes back from the trash. When it is off, such a node stays marked for recompilation. "Recompute configuration", the synchronisation of a group and a change of certificate always compile (2.0.1). |

> **Credential stored encrypted at rest.** `configuration_repo_password` is never
> stored in plaintext in the database: it is encrypted (AES-256-GCM) with
> `dsc_pullserver.credential_encryption_key` from `config.json`, and decrypted in
> memory only when the repository is synchronized. Generate that key once with
> [scripts/Generate-CredentialEncryptionKey.ps1](../../scripts/Generate-CredentialEncryptionKey.ps1) (it adds the key to `config.json` and refuses to overwrite an existing one). **If a repository credential is configured but no key is set, the server refuses to start.** To rotate the key — e.g. after a suspected compromise — put the new key in `config.json` and run `<exe> rotate-credential-key -old-credential-key <current-key>` to re-encrypt the stored credential, then start normally.

---

## Compiler contract

![From a Git commit to the nodes: synchronisation, compilation, import, publication](../img/diagrams/configuration-flow.png)

The sync flow:

1. Clones/fetches the configured `configuration_repo_branch` into `configuration_repo_directory`.
2. Runs the compiler script with the configured `configuration_powershell_executable`:

   ```powershell
   pwsh -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass \
     -File <compiler_script> -SourcePath <checkout_dir> -OutputPath <temp_output>
   ```

3. The compiler must write **one `.mof` file per configuration** into `<temp_output>`. The file name maps to the configuration name; **names must be unique** (duplicate names are rejected).
4. The generated MOFs are imported into the configuration model store, **versioned**, and agents assigned to a changed configuration are marked `pending_apply` so they receive the update. A MOF that only differs by its compilation date is **not** a new version (2.0.0-rc5): its node keeps its state, its ring keeps its version and its approval, and an automatic freeze stays in place. A credential that is encrypted again, or a `SourceInfo` line number that moved, is a difference.

> **Compilation only runs when the Git checkout actually changed** (fresh clone or fast-forward). PowerShell encrypts a credential differently at each compilation, so recompiling an unchanged repository would otherwise publish a new version for those nodes on every tick. A newly registered node always compiles, even when the repository is current.
>
> The server records the last commit whose configurations were **all** compiled and
> imported (`last_imported_commit`). A commit whose compilation or import failed is
> tried again at the next sync, and compiling a single node does not settle a commit
> for the others. A node skipped by the compiler script itself (a warning, exit
> code 0) is not retried.
>
> **With deployment rings**, one case can bypass the validation of an upstream ring: when
> some of its nodes fail to compile, the other rings still get the new version
> ([#56](https://github.com/openinfraops/powershell-dsc-pullserver/issues/56)). Check the
> warnings of the synchronisation before you approve a ring.
>
> To match this, the **node compilation context is resolved lazily** on the scheduled worker: each node's properties/tags (`Node properties resolved`) are read **only when the repository has changed and a compilation is about to run**. When the repository is up to date (the common case), the periodic worker makes **no** per-node resolution pass.

### Which commit a single node gets

A node is also compiled alone: when its certificate changes, with "Recompute configuration", or with
the synchronisation of its group. When `compile_configuration_on_node_registration` is on, it is also
compiled when it enrols, leaves the quarantine or comes back from the trash.

| Deployment rings | Commit used |
|---|---|
| Enabled | The last commit that the synchronisation imported (2.0.1). A commit pushed since then waits for the next synchronisation, so that it goes through the rings |
| Disabled | The latest commit of the branch |

**When the certificate of a node changes**, the commit is the one of the version that the node must
run (2.0.2). An old version that an administrator restored stays the target. When this commit is not
known, or when the node has configurations from several commits, the table above applies.

A restored version still gives way to the next commit, and to "Recompute configuration". To keep it,
undo the commit in the repository with `git revert` too.

With the rings enabled:

- To publish a new commit, let the synchronisation run, or press **Run** on the Scheduler page.
  This is the only way when the periodic synchronisation is off.
- A node whose configuration only exists in a newer commit is compiled by the next
  synchronisation, not at once.
- The Git server is not contacted when the local copy holds the commit. When the local copy is
  already on a newer commit, after an import that failed, the imported one is written to a
  temporary directory, without a `.git` directory: a compiler script must not need it.
- When the compilation is not possible, the node stays marked for recompilation and the reason
  is in the log. This happens before the first import, or when the history of the branch was
  rewritten and the local copy deleted. Run the synchronisation.

### A new certificate while the ring is closed

A new certificate encrypts a version again, it does not publish one (2.0.2):

| The node | What it gets |
| --- | --- |
| Up to date | the version that it runs, encrypted for its new certificate |
| Behind, and its ring lets the target through | the target |
| Behind, and its ring is closed, frozen, paused or waits for an approval | the version that it runs, encrypted for its new certificate, then the target when the ring opens |

In the last case, the server compiles again the commit of the version that the node runs. It
stores the MOF as an old version of the configuration, sent by `certificate_renewal`: the target,
the ring and the other nodes do not change. Each download is audited as
`configuration.download_held`.

The node waits for its ring, as before, and the log says why, when:

- the commit of the version that it runs is not known: a MOF sent by hand, or published before 2.0.1;
- this commit gives another content now, for example because a tag of the node changed;
- the node never reported a configuration. This is the case of a server that was reinstalled and
  registers with another `AgentId`;
- the compilation fails. It is not started again by itself.

The content is compared without the encrypted credentials, which the server cannot read. This is
why the commit must be the same: another one can change a password only. The tags and the
properties of the node are not compared. If you change one that only selects another password, the renewal of the
certificate can deliver this password while the ring is closed.

A node in maintenance, in quarantine, or whose registration waits for an approval gets nothing
more than before. When a node has several configurations, only the one that the rings follow is
concerned.

### Which commit a node runs

The page of a node shows three versions of its MOF: **Target**, the one it must run, **Served**,
the last one the server sent, and **Applied**, the last one it reported. Each has the first
characters of its SHA-256 and, since 2.0.1, the commit that it was compiled from.

- A MOF that a new commit does not change keeps the commit that published it.
- A MOF sent by hand has no commit.
- The commit of the MOFs published before 2.0.1 is not known. It is filled in when the
  synchronisation compiles them again and gives the same MOF.

### Stop a synchronisation

While a synchronisation runs, manual or automatic, **Stop** replaces **Run** on the Scheduler page for
an administrator (2.0.1).

- The Git step and the compilation are interrupted, with the processes that the compiler started.
- The import into the database is not: it is one transaction and must end. The button is not shown then.
- Nothing is published. The run is shown as "Cancelled", and the audit log says who stopped it.
- **The commit is compiled again by the next synchronisation.** The next automatic one starts after a
  full interval. To keep a wrong commit from being published, correct it in the repository, or turn
  the periodic synchronisation off.
- A node that is compiled alone is not concerned.

### When the synchronisation stays in error

The server only moves its local copy **forward** on the branch. It never rewrites or
overwrites it, so these cases need an action from an administrator. The error is in the
history of the task, on the Scheduler page:

| What happened | Error |
|---|---|
| The history of the branch was rewritten (forced push, amended commit, rebase) | `fast-forward branch "main": non-fast-forward update` |
| The URL of the repository was changed | `repository origin does not match configured URL` |
| The branch to synchronise was changed | `checkout branch "prod": reference not found` |
| A file of the local copy was changed by hand | `fast-forward branch "main": worktree contains unstaged changes` |

Until it is fixed, no new commit is imported. Without deployment rings, no node can be compiled
again either. The nodes keep the configuration that the server already has.

**To fix it**, delete the local copy: the server clones the repository again.

1. Check that the repository, the branch and its last commit are the right ones. After a
   forced push, make sure that it was intended.
2. Stop the service.
3. Delete the directory set in `configuration_repo_directory`. A relative path starts from the
   directory of the executable: by default, `data\configuration-repository` in the
   installation directory. It only holds the copy of the repository: the database, the nodes
   and the published configurations are not in it.
4. Start the service. The synchronisation runs at start-up when it is enabled, with the new URL
   or the new branch. Otherwise, run "Configuration repository sync" from the Scheduler page.

The new commit is then compiled for **all** the nodes. A configuration that changed gets a new
version and goes through the rings, like any commit. As usual, a MOF with encrypted credentials
is a new version at each compilation.

To avoid this, protect the branch against forced pushes in your Git server, and undo a commit
with `git revert`, which adds a commit instead of removing one.

### Credential encryption (per-node certificate)

When compiling a node's configuration, the server supplies the node's **certificate DER** (base64, from `agents.certificate_der` — captured at registration over mTLS) in the compilation context (`certificate_der`). The compiler writes it to a temporary `.cer`, and passes it to DSC as `CertificateFile` via `-ConfigurationData`, so DSC **encrypts every `[PSCredential]`/`[SecureString]` in the MOF** with the node's public certificate (CMS envelope). The node, holding the matching private key, decrypts it at apply time; `PSDscAllowPlainTextPassword` stays `$false` (no plaintext in the MOF).

- **Not a path:** the certificate material is passed **by value** (from the DB), not as a `.cer` path supplied by the caller. The temporary `.cer` is internal to the compiler and deleted after compilation.
- **Certificate requirements:** the node certificate must be **RSA** (`1.2.840.113549.1.1.1`), carry the **Document Encryption** EKU (`1.3.6.1.4.1.311.80.1`), **and** have a **KeyUsage** (OID `2.5.29.15`) containing **`DataEncipherment` OR `KeyEncipherment`** (DSC rejects a cert with only `DigitalSignature`, even if RSA + EKU are correct). Otherwise `Test-CertificateForDSCEncryption` returns `$false` and the compiler **strips the credentials**, producing an **anonymous** MOF rather than failing.
- **Single source of truth.** At registration/re-registration the certificate
  identity (`certificate_thumbprint`, `subject`, `issuer`, `notbefore`/`notafter`)
  is derived from the **presented mTLS certificate**, so `thumbprint ==
  sha1(certificate_der) == certificate_public_key` by construction. The
  node-declared `CertificateInformation` is used only as a fallback when no
  certificate is presented (HTTP cleartext / validation disabled).
- **Rotation:** `certificate_der` is refreshed at registration/re-registration and
  **resynchronized opportunistically** whenever the node next contacts the server
  presenting its current certificate (the cert↔node binding check). After a forced
  `CertificateRotation` it briefly remains the **old** certificate (the TLS cert
  presented is the old one; the new cert arrives only as SPKI in the body), so
  the server compares `sha1(certificate_der)` to `certificate_thumbprint` and, on
  mismatch, **skips the credential** (with a warning) until the node's next
  contact presents the new certificate — preventing the MOF from being encrypted
  with a key the node no longer holds.

The operator-side secret (`[Encrypted]` in the `.psd1`) is a separate, first layer (see `DSCConfigurationRepo/README.md`).

### Requirements

- **Windows** and **PowerShell** on the server (`pwsh` — PowerShell 7 — recommended; Windows PowerShell 5.1 via `powershell.exe` also works).
- The DSC resource modules referenced by the configurations must be installed for that PowerShell environment.
- The service account needs **network access** to the Git repository and **write access** to `configuration_repo_directory` and the temporary output directory.
- **Use only a trusted repository** — the configured compiler script is **executable code** run server-side.

See [`powershell/DSCConfigurationRepo/README.md`](../../powershell/DSCConfigurationRepo/README.md) for the layouts that the compiler accepts, and [DSC configuration examples](dsc-examples.md#3-a-fleet-from-git) for a complete repository that gives one MOF per node.
