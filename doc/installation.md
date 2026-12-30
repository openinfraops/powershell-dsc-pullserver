# Installation Guide

This page explains how to install and deploy the Go DSC Pull Server.

## Prerequisites

The server is a single self-contained **Go** executable (no Go runtime required on the target host). Before installing, ensure:

- **Operating system:** Windows is the primary target. The binary itself is cross-platform (the `init-bootstrap-admin` CLI and the web UI run anywhere), but the DSC config-repository **compilation** feature requires Windows + PowerShell (7 recommended, Windows PowerShell 5.1 works too).
- **Database:** either **Microsoft SQL Server** (MSSQL) or **SQLite** (embedded). Choose the driver in `config.json` → `database.driver`. Schema is managed by the embedded migration runner (SQLite + MSSQL); see [Upgrade/Migration](#upgrademigration) for how an existing database is upgraded.
- **Windows PowerShell** — **only required** if you use the Git-backed **configuration repository** (compilation). The compiler script (`Compile-Configurations.ps1`) imports the `PSDesiredStateConfiguration` module, which ships with **Windows PowerShell 5.1** and is also available in **PowerShell 7 (`pwsh`)** — **either works**. `pwsh` is the default (`configuration_powershell_executable`), but you can point it at `powershell.exe` if only Windows PowerShell 5.1 is installed. Must be installed on the server and reachable by the service account. The DSC resource modules referenced by your configurations must be installed for that PowerShell environment.
- **Certificates:**
  - A **server certificate + private key** (PEM) for HTTPS, configured via `cert_file` / `key_file` (DSC and/or web UI). Use a certificate trusted by the clients.
  - For **client-certificate validation** (`enable_client_cert_validation: true`), the DSC endpoint operates in **mutual TLS (mTLS)**: each DSC node presents its **own client certificate** on every pull. See [DSC security](dscpull/security.md) for the thumbprint-binding model. mTLS requires HTTPS.
- **Registration key** (`dsc_pullserver.registrationKey`) — shared secret used by DSC nodes to register. Generate a strong value with [scripts/Generate-SecureKeys.ps1](../scripts/Generate-SecureKeys.ps1) (the same script generates the JWT signing secret for `web_ui.shared_secret`).
- **JWT signing secret** (`web_ui.shared_secret`, or `dsc_pullserver.shared_secret` for backward compatibility).
- **Network / ports:**
  - DSC pull server port (`8484` in the example configs).
  - Web UI / API port (`443` in the example configs).
  - Open these in the firewall. In HTTPS mode bind the ports to a trusted certificate.
- **Service account** (when installing as a Windows service): a least-privilege account is recommended (see [Best practices](#windows-deployment-best-practices)). It needs **read** access to the executable, `config.json`, the certificates, and the optional `ui_dir` overlay folder (if used); **write** access to `config.json` and its folder if you save the **Scheduler** or **SAML** page of the console (the server writes a new file, then puts it in place of the old one with the same access rights, 2.0.1); and **write** access to the **data directory** (where the SQLite `dsc.db` file and the log files `dsc-pull-server.log` + `dsc-pull-server-*.log` are created) and the configuration-repository checkout directory (if used). The web interface, templates and SQL schema are embedded in the binary, so no `web/`, `templates/` or `db/` folders are required.

## Steps

1. **Download the latest release:**
   - Go to the [GitHub Releases page](https://github.com/openinfraops/powershell-dsc-pullserver/releases) and download the pre-built executable for your platform.
   - **Release candidates** (`v2.0.0-rc1`, `v2.0.0-rc2`, …) are published as GitHub **pre-releases** (never the "latest" release) and are **not for production**. They carry the candidate version in the About page and metrics, and are intended for validation on a copy of a production database. Download the newest **stable** release for production.
   - Extract the archive. The executable is **self-contained**: the web interface, HTML templates and SQL schema are embedded in the binary, so no extra folders are required. Only the executable and `config.json` are needed at run time.
   - Place the executable and `config.json` in your desired location.

   **Expected directory structure:**
   ```
   go-dsc-pull/
   ├── DSC-Admin-Console.exe
   └── config.json
   ```
   (SQLite creates the database `dsc.db` next to the executable; an optional `ui_dir` overlay folder and the configuration-repository checkout are used only if you configure them.)

2. **Configure the application:**
    - Edit `config.json` for database, SAML, and web UI settings.
   - See example configuration files:
   - For SAML configuration details, see [SAML configuration documentation](webui/authentication.md).
       - [config_sqlite.json](example/config/config_sqlite.json) (SQLite, no SAML)
       - [config_mssql.json](example/config/config_mssql.json) (MSSQL, no SAML)
       - [config_nosaml.json](example/config/config_nosaml.json) (SQLite, SAML disabled)
       - [config_saml.json](example/config/config_saml.json) (MSSQL, SAML enabled)
   - Place your SSL certificate and key files in the specified paths.
   - **Generate the secrets** (`dsc_pullserver.registrationKey` and `web_ui.shared_secret`) with the provided script, then copy them into `config.json`:
     ```sh
     .\scripts\Generate-SecureKeys.ps1 -PrintSecrets
     ```
     The script prints strong values and can emit them as JSON (`-AsJson`) or write them to a file (`-OutputFile .\secret-keys.txt`). Prefer `-OutputFile` (a file restricted to the current user) and avoid `-PrintSecrets` where host output may be captured by a transcript or CI log. Never use a short/guessable secret.
   - **Generate the configuration-repository credential-encryption key.** If you use the Git-backed **configuration repository** (Scheduler), generate the `dsc_pullserver.credential_encryption_key` with the dedicated script, which adds it to `config.json` and **refuses to overwrite an existing key**:
     ```sh
     .\scripts\Generate-CredentialEncryptionKey.ps1
     ```
     The repository Git password/token stored in the database is **encrypted at rest** with this key (AES-256-GCM). **If a repository credential is configured but `credential_encryption_key` is missing, the server refuses to start.** (If you do not use the configuration repository, this step is not required.)

3. **Database setup:**
   - **SQLite:** nothing to do. The server creates the `dsc.db` file and the tables automatically on first start (`db.InitDB`).
   - **MSSQL:** the **database** must exist on your SQL Server instance (`CREATE DATABASE DSCPullServer`). The **tables** are created automatically by the server on start via the migration runner; the [internal/store/migrations](../internal/store/migrations) files are provided as a reference (and for pre-provisioning if you prefer to create the schema before first run).
   - The server loads and initializes the schema automatically when the database is empty (check `dsc-pull-server.log` for confirmation). You do **not** need to run the schema script manually on a fresh install.

4. **Create the initial administrator account:**
   - On first run, the server no longer creates a default admin account (`admin@localhost / password`). Initialize the first administrator locally with a strong, randomly generated password:
     ```sh
     ./DSC-Admin-Console.exe init-bootstrap-admin
     ```
   - The command reads `config.json`, initializes the database schema if needed (the schema is embedded, so no `db/` directory is required next to the executable), creates the `admin@localhost` account (role `admin`) **only if no user exists**, and prints a **single-use 30-character random password** on the console.
   - Store this password securely and change it after the first login. Re-running the command **refuses to overwrite** an existing account.

> **Configuration file location.** `config.json` is resolved **next to the executable**, so it is found regardless of the process working directory (the Windows SCM starts the service in `System32`). Override the location with the `--config <path>` flag or the `DSC_CONFIG` environment variable:
>
> ```sh
> ./DSC-Admin-Console.exe --config C:\shared\dsc\config.json
> ./DSC-Admin-Console.exe --config C:\shared\dsc\config.json init-bootstrap-admin
> ```
>
> An absolute `--config` path is used as-is; a relative one is resolved next to the executable.

5. **Deploy the server (install as a Windows service):**
   - The recommended deployment is as a **Windows service** so it starts automatically and runs in the background. The provided script installs the files, the registry, the service and the "Add/Remove Programs" entries:
     ```sh
     .\scripts\install-windows.ps1 -SourcePath . -CreateService
     ```
     Run it from the extracted release folder, in **Windows PowerShell 5.1** as Administrator. This registers the service as **`DSC-Console`** (binary `DSC-Admin-Console.exe`) and does not start it. See [Install, update and uninstall on Windows](#install-update-and-uninstall-on-windows) for what the scripts change and keep.
   - Alternatively, register it manually with `sc.exe`:
     1. Open a command prompt as Administrator.
     2. Run the following command (adapt the path as needed):
        ```sh
        sc.exe create DSC-Console DisplayName= "DSC-Admin-Console" binPath= "C:\\Path\\To\\DSC-Admin-Console.exe" start= auto
        ```
     3. Start the service:
        ```sh
        sc.exe start DSC-Console
        ```
     4. To stop or delete the service:
        ```sh
        sc.exe stop DSC-Console
        sc.exe delete DSC-Console
        ```
   - (Alternative) Run the executable in the foreground for a quick test:
     ```sh
     ./DSC-Admin-Console.exe
     ```
   - See [Windows Deployment Best Practices](#windows-deployment-best-practices) for the least-privilege service account and recommended permissions.

6. **Certificate management:**
   - Use a trusted certificate for production.
   - The example `config.json` files enable **mutual TLS** (`enable_client_cert_validation: true`). When enabled, the DSC endpoint **always** requires a client certificate (mTLS); `bypass_ca_validation` then only controls whether the chain/CA is validated (`true` = accept self-signed node certs and rely on the enrolled thumbprint; `false` = also validate the chain against the OS system trust store). A client certificate requires HTTPS.

7. **Web UI access:**
   - Open your browser and go to `https://your-server:443/web` (or the port specified).
   - **The console session cookie is `Secure` unconditionally.** Behind a
     plain-HTTP front (a hostname other than `localhost`) the browser drops it and
     the login loops. Access the console over HTTPS, or keep it on `localhost`
     for a local test. (This is a documented trade-off, not weakened to support
     plain HTTP.)

8. **PowerShell module:**
   - Import the module from `powershell/DSCPullServer/`.
   - Authenticate and manage agents, modules, and configurations.

## Troubleshooting
- Check the `dsc-pull-server.log` file (written next to the executable) for errors. Logs are also split by area into `dsc-pull-server-{ui,dsc,scheduler,core}.log` (see [Log files & log rotation](logging.md)).
- Ensure all ports are open and certificates are valid.
- Review `config.json` for correct paths and settings.

## Install, update and uninstall on Windows

The three scripts are in `scripts\` of the release. Run them as Administrator in **Windows PowerShell 5.1** (`powershell.exe`): they do not work in PowerShell 7.

| | `install-windows.ps1` | `update-windows.ps1` | `uninstall-windows.ps1` |
| --- | --- | --- | --- |
| Files | copied to `%ProgramFiles%\DSC-Admin-Console` | replaced by the new release | the whole folder is **deleted** |
| `config.json` | kept if it exists (`-OverwriteConfig` replaces it) | same | deleted, saved with `-KeepConfig` |
| SQLite database | not touched | not touched; migrated when the server starts | saved, then deleted with the folder |
| Service | created with `-CreateService`, not started | stopped, then started again | stopped and removed |
| Restart after a failure | configured if nothing is set | same | |
| Access to the folder | Administrators and SYSTEM; read for the account of an existing service | same | |

**Before an update:** make the two backups of [Back up and roll back an update](#back-up-and-roll-back-an-update).

### Uninstall (2.0.0-rc5)

"Add/Remove Programs" and `uninstall-windows.ps1` do the same thing.

> **Up to 2.0.0-rc4, uninstalling deletes a SQLite database that is in the installation folder**, which is where a relative path such as `dsc.db` puts it. The installed script is the one that runs, so update to 2.0.0-rc5 first, or copy the database by hand.

- The SQLite database is copied to `%ProgramData%\go-dsc-pull\database-<date>`, which only Administrators and SYSTEM can read. If the copy fails, nothing is deleted. `-DeleteDatabase` skips the copy.
- `-KeepConfig` saves `config.json` to `%ProgramData%\go-dsc-pull`. Use it if you plan to install again: it holds the key that decrypts the password of the configuration repository. With a version older than 2.0.1, the script stops halfway with this option: update first.
- `-BackupOperator "DOMAIN\account"` gives that account a read access to these copies.
- **Not saved:** the logs, the certificates and keys stored in the folder, and the Git checkout. Copy the certificates first if you need them.
- A database outside the folder, or on SQL Server, is not touched.

```powershell
.\scripts\uninstall-windows.ps1 -KeepConfig
```

**To get the data back:** install again, copy `config.json` and **all** the files of `database-<date>` to the folder where the database was, then start the service. The version you install must be the same or a newer one.

## Back up and roll back an update

An update changes two things: the **application** (executable, `config.json`, certificates) and the **database** (its schema is migrated when the server starts). Back up both before, and roll back **both together**: a previous version refuses to start on a database that a newer one has migrated.

### 1. Back up, before the update

Stop the service first, so that both backups are from the same moment and no change is lost:

```powershell
Stop-Service DSC-Console
```

**The application**, one of:

- **a snapshot of the virtual machine**. It is the simplest and covers everything on the machine;
- **a copy of the whole application folder**, with its permissions:
  ```powershell
  robocopy "C:\Program Files\DSC-Admin-Console" "D:\Backup\DSC-Admin-Console" /MIR /COPYALL
  ```
  `robocopy` succeeded when its exit code is below 8. The copy holds the secrets of `config.json` and the private keys: put it where only administrators can read.

  Outside this folder, also copy the certificates, the `ui_dir` folder and the Git checkout if `config.json` points elsewhere. The certificate that decrypts the `[Encrypted]` values is in the Windows store (`Cert:\LocalMachine\My`), not in the folder: an update does not touch it, but you need it on a new machine.

**The database**:

- **SQL Server:** a full backup. A snapshot of the pull server does not contain a database that is on another server.
  ```sql
  BACKUP DATABASE [DSC] TO DISK = N'D:\Backup\DSC-before-update.bak' WITH COPY_ONLY, CHECKSUM, INIT;
  ```
- **SQLite:** copy `dsc.db`, and `dsc.db-wal` and `dsc.db-shm` if they exist, together and with the service stopped. When the database is in the application folder, which is the default, the copy of the folder or the snapshot already contains it.

Then update: `update-windows.ps1` starts the service at the end (unless you give `-NoServiceRestart`), and the server migrates the database.

### 2. Roll back

1. Stop the service: `Stop-Service DSC-Console`.
2. **Restore the application:** go back to the snapshot of the virtual machine, or copy the folder back. `/MIR` also deletes the files that the update added:
   ```powershell
   robocopy "D:\Backup\DSC-Admin-Console" "C:\Program Files\DSC-Admin-Console" /MIR /COPYALL
   ```
   After a snapshot, stop the service again if it started: the database is not restored yet.
3. **Restore the database**, before the service starts:
   - **SQL Server:**
     ```sql
     USE master;
     ALTER DATABASE [DSC] SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
     RESTORE DATABASE [DSC] FROM DISK = N'D:\Backup\DSC-before-update.bak' WITH REPLACE, CHECKSUM;
     ALTER DATABASE [DSC] SET MULTI_USER;
     ```
   - **SQLite in the application folder:** nothing to do, step 2 restored it.
   - **SQLite elsewhere:** delete the current `dsc.db`, `dsc.db-wal` and `dsc.db-shm`, then copy back **all** the files of the backup. A `-wal` file left from the newer version would damage the restored database.
4. Start the service: `Start-Service DSC-Console`.
5. Check the version on the About page, the end of `dsc-pull-server.log`, and that the nodes report again.

After a copy of the folder, "Add/Remove Programs" still shows the version you left: it reads the registry, which a snapshot restores but the copy does not.

### What a roll back loses

The database goes back to the moment of the backup:

- the reports, the audit entries, the approvals and the settings changed since then are lost;
- a node **registered since then** is unknown and must register again;
- a node whose **certificate was renewed since then** is refused when the validation of client certificates is enabled, and must register again.

So roll back early: keep the snapshot and the backups until the new version has run long enough, then delete the snapshot.

## Upgrade/Migration

- **Minimum supported source version:** you can upgrade to 2.0.0 from **v1.16.0** or later. To upgrade from an older version, first upgrade to the most recent v1.16.x release, then to 2.0.0. `migrate` (and the server at start-up) refuses a database whose recorded schema version is older than v1.16.0 with an explicit message, leaving it untouched. See the [2.0.0 release note](releases/release_v2.0.0.md) for the supported versions matrix.
- **Back up** the application and the database before upgrading: see [Back up and roll back an update](#back-up-and-roll-back-an-update).
- **Apply the migration:** replace the executable, then run the `migrate` subcommand (or simply start the server, which applies any pending migration on start):
  ```sh
  .\DSC-Admin-Console.exe migrate
  ```
  The migration is idempotent (a second run is a no-op) and records the applied versions in `schema_migrations`.
- **Restart the server** after upgrade and confirm the schema initialisation in `dsc-pull-server.log`.

### Upgrade by a DBA

If the application account cannot be granted DDL rights (a common policy when a
DBA owns the schema), you do not need to hand-play migration `0002` and risk
skipping the Go-side data checks. Two read-only subcommands of `migrate` let a DBA
validate and apply the upgrade by hand, while the server stays the single source
of truth for the schema:

> **Use a read-only account for `--check` and `--out`.** Neither subcommand ever
> writes to the database. On SQLite the file is opened in strict read-only mode
> (`mode=ro`); on SQL Server the driver has no true read-only connection mode, so
> the same guarantee is enforced by the command itself (it issues only `SELECT`s
> and writes the script to a file, never to the database). Grant the DBA the
> narrowest login that can read the schema and the relevant data — the read-only
> behaviour is not enforced by the SQL Server login.

1. **Back up** the database (and the configuration-repository checkout if used).
2. **Check readiness** — read-only, prints a report and exits non-zero when a
   blocker is present (for example `agent_id` values that differ only by case, or
   a source version older than the minimum supported version). On SQL Server it
   also warns when the language of the login puts the day before the month, as in
   French: this does not affect the server, only your own SQL scripts:
   ```sh
   .\DSC-Admin-Console.exe migrate --check
   ```
3. **Generate the script** — connects read-only and writes a single SQL file with
   the pending migrations in order, their exact checksums (the SHA-256 the runner
   computes) and the `schema_migrations` bookkeeping rows, so the server
   recognises the database as migrated on the next start. It **refuses** to write
   the file when the data would block the migration (`agent_id` values colliding
   by case, or not yet canonical) and tells you what to run first:
   ```sh
   .\DSC-Admin-Console.exe migrate --out upgrade.sql
   ```
4. **Review the file.** The header states the source and target version, the
   engine (SQLite or SQL Server), the generation date and the SHA-256 of the body.
   The body is deterministic: the same database state and the same binary produce
   a byte-identical file, so it can be reviewed and versioned.
5. **Apply it** with the engine's client, as the DBA:
   - SQL Server: `sqlcmd -S <server> -d <database> -i upgrade.sql -b` (the `-b`
     switch halts on the first error);
   - SQLite: `sqlite3 dsc.db < upgrade.sql` (use `.bail on` so a pre-check
     failure stops the script).
6. **Start the server.** It reads `schema_migrations`, sees the migrations as
   already applied and does not re-run them.

## Windows Deployment Best Practices

- **Run as a least-privilege service account**, not `LocalSystem`. Grant only the permissions the server needs:
  - read: the executable, `config.json`, the TLS certificate/key, the SAML SP key/cert, and the optional `ui_dir` overlay folder (if used);
  - read on the **private key** of the secret-encryption certificate, if your configurations have `[Encrypted]` values: see [who can read the private key](dscpull/security.md);
  - write: a **separate data directory** (for the SQLite `dsc.db` file) and the configuration-repository checkout directory (if used). **Do not grant the service account write access to the installation (code) tree**: it contains the service binary and the uninstall script, and a writable tree would let a low-privilege principal replace them for later privileged execution. The server keeps two things in the folder of `config.json`: the settings saved on the **Scheduler** and **SAML** pages, and the local copy of the SAML metadata (2.0.1). To allow them without opening the code tree, put `config.json` in a folder of its own, give its path in the system environment variable `DSC_CONFIG` (`install-windows.ps1` writes the command line of the service again, so it would drop a `--config`), restart the service, and grant the write access on that folder only. Without this right the server works, but in the `hybrid` mode SAML stays closed after a restart while the identity provider does not answer.
  - **Not possible yet for such an account** ([#19](https://github.com/openinfraops/powershell-dsc-pullserver/issues/19)): the log files are written next to the executable and the console saves some settings in `config.json`. Both are in the installation tree, so there are no log files and those settings cannot be saved. Use `LocalSystem` if you need them.
  - If the account does not have rights to `C:\Windows\System32\...` etc., that is expected — do not widen permissions.
- **Changing the service account.** After you change it, give it a read access to the installation tree: `icacls "C:\Program Files\DSC-Admin-Console" /grant "DOMAIN\account:(OI)(CI)RX" /T`. `update-windows.ps1` keeps that access at each update (2.0.0-rc5).
- **Restart after a failure.** Windows does not restart a failed service unless it is told to. The install and update scripts configure it (after 1, 1 and 5 minutes) when no recovery action is set yet; your own settings are kept. For a service created by hand:
  ```sh
  sc.exe failure DSC-Console reset= 86400 actions= restart/60000/restart/60000/restart/300000
  sc.exe failureflag DSC-Console 1
  ```
- **Protect the installation tree.** The install/update scripts now restrict the installation directory so only **Administrators** and **SYSTEM** can modify it (inheritance disabled, owner = Administrators). Keep the executable and the uninstall script under this protected tree; never place the writable data directory inside it. Use the default protected `Program Files` path, or verify that a custom install path is not writable by a standard user.
- **Restrict file permissions.** Set `config.json` to `0600` (it holds secrets and the DB password). Protect the TLS private key and the SAML SP key the same way. The server writes `config.json` with `0600` when it persists settings.
- **Use a properly formed HTTPS certificate.** The certificate hostname/SAN must match the hostname or IP the clients use. For the DSC endpoint the certificate is presented to the node LCM; for the web UI it is presented to browsers. The server warns at startup when HTTPS is disabled, and **refuses to start** (fail-closed) if `enable_client_cert_validation` is enabled while the DSC endpoint is served over plain HTTP (see [DSC security](dscpull/security.md)).
- **Open only the needed ports** in the firewall (DSC `8484`, web UI `443`). Do not expose plain HTTP to the network.
- **Enable log rotation** (`enable_log_rotation: true`) and monitor the size of the log files (`dsc-pull-server.log` and the per-category `dsc-pull-server-*.log`) and their rotated backups. To keep only the combined log, set `dsc_pullserver.disable_category_logs: true`.
- **Graceful shutdown.** Stopping the Windows service lets in-flight requests finish (10 s at most). It does not wait for a background task that is running, such as a compilation ([#17](https://github.com/openinfraops/powershell-dsc-pullserver/issues/17)): prefer `sc.exe stop DSC-Console` over killing the process. Avoid `taskkill /F`, which tears down requests mid-flight. On **non-Windows** (Docker, systemd), send **`SIGTERM`** or **`SIGINT`** so the process shuts down gracefully (it drains in-flight requests within the 10 s shutdown window) instead of `SIGKILL`.
- **Upgrade procedure.** [Back up the application and the database](#back-up-and-roll-back-an-update) first. Replace the executable, then run `.\DSC-Admin-Console.exe migrate` (or simply start the server, which applies any pending migration on start), then restart the service. Verify `schema_migrations` and the schema-initialisation lines in `dsc-pull-server.log`.
- **Upgrading an existing deployment with a configuration-repository credential.** The Git password/token previously stored in **plaintext** in the database is now **encrypted at rest**. On first start after this upgrade, the server **migrates the existing credential to ciphertext** automatically — **provided `dsc_pullserver.credential_encryption_key` is set**. If that key is missing while a repository credential exists, the server **refuses to start**: run `.\scripts\Generate-CredentialEncryptionKey.ps1` to add the key, then start. (If you do not use the configuration repository, no key is required.)
- **Back up the application and the database** before any upgrade or maintenance ([how, and how to go back](#back-up-and-roll-back-an-update)).

## Security Notes
- Always use HTTPS in production.
- Restrict admin access and review logs regularly.
- The initial admin password is generated randomly by `init-bootstrap-admin` (30 characters) and printed **once** on the console. Change it after the first login. The server never creates a default/known admin password automatically.