# Operator scripts

This directory holds **operator scripts** used to build, install, update and
uninstall the DSC Pull Server on Windows, plus a small set of helper/secret
generators. They are PowerShell scripts meant to be run by an administrator (or
by CI), not modules imported into your own scripts.

## Which scripts are where

There are two similarly-named directories — this one (`scripts/`) and
[`powershell/`](../powershell/):

- **`scripts/`** — the *operator/ops* scripts: build, install, update, uninstall,
  key generation. These are invoked directly (`./scripts/install-windows.ps1 …`).
- **`powershell/`** — the *product* PowerShell modules: the `DSCPullServer` module
  (`Convert-DSCPassword`, session helpers) and the `DSCConfigurationRepo` module
  (the repository compiler). These are modules you `Import-Module`; they are not
  run from a shell the way the ops scripts are.

## Scripts

| Script | Purpose |
| --- | --- |
| `build-windows.ps1` | Builds `DSC-Admin-Console.exe` with the version/commit/build-date stamped via `-ldflags` (and the `goversioninfo` Windows resource file). Run from the repository root. |
| `install-windows.ps1` | Installs the console (copies the binary, registers the Windows service, writes the uninstall/registry keys) and asks Windows to restart the service after a failure. Run as Administrator. |
| `update-windows.ps1` | Replaces an existing installation with a newer build, keeping the service, its account and the configuration. Run as Administrator. |
| `uninstall-windows.ps1` | Removes the console, the service and the registry keys. A SQLite database inside the installation directory is first copied to `%ProgramData%\go-dsc-pull\database-<date>`; `-DeleteDatabase` skips that copy, `-KeepConfig` also keeps `config.json`. |
| `Generate-SecureKeys.ps1` | Generates cryptographically secure random values for the two secrets the console config requires. |
| `Generate-CredentialEncryptionKey.ps1` | Generates `dsc_pullserver.credential_encryption_key` (a 256-bit key) and writes it into `config.json`. |

The install, update and uninstall scripts need **Windows PowerShell 5.1**. What they
change and keep is described in
[Install, update and uninstall on Windows](../doc/installation.md#install-update-and-uninstall-on-windows).

## Tests

[`tests/`](tests/) holds the Pester tests for the scripts (run by CI; `Windows-Service.Tests.ps1` installs, updates and
removes a real service, so run it on a test machine only), e.g.
`Invoke-Pester ./scripts/tests/Generate-SecureKeys.Tests.ps1 -Output Detailed`.
