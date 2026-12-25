# Release v1.10.0

Date: 2026-11-29

Feature release: the pull server can now encrypt the `[PSCredential]` embedded in
each node's compiled MOF with the **node's own certificate**, so the secret is
never stored in plaintext in the MOF (`PSDscAllowPlainTextPassword` stays
`false`).

## Feature: per-node credential encryption in the compiled MOF

The server stores the node certificate **DER** (base64) in the new
`agents.certificate_der` column, captured from the presented mTLS client
certificate at registration/re-registration. At compile time the compiler writes
the DER to a temporary `.cer` and passes it to DSC as `CertificateFile` via
`-ConfigurationData`; DSC then encrypts every `[PSCredential]`/`[SecureString]`
in the MOF with the node's public certificate (CMS envelope). The node, holding
the matching private key, decrypts it at apply time.

- **By value, never a path.** The certificate material is passed by value (from
  the DB) — no `.cer` path between the caller and the script; the temporary
  `.cer` is internal to the compiler and deleted afterwards.
- **Certificate requirements.** `Test-CertificateForDSCEncryption` only accepts
  a certificate that is **RSA** (`1.2.840.113549.1.1.1`), carries the
  **Document Encryption** EKU (`1.3.6.1.4.1.311.80.1`), **and** whose
  **KeyUsage** (OID `2.5.29.15`) contains `DataEncipherment` **or**
  `KeyEncipherment`. Otherwise the compiler **strips the credentials** and
  produces an **anonymous** MOF rather than failing. (DSC rejects a certificate
  with only `DigitalSignature`, even when RSA + EKU are correct.)
- **Rotation.** `certificate_der` is refreshed at registration/re-registration and
  is **resynchronized opportunistically** whenever the node next contacts the
  server presenting its current certificate (the cert↔node binding check). After
  a forced `CertificateRotation` the TLS certificate presented is the **old** one,
  so the DER is updated on the node's **next** request once it presents the new
  certificate; in the brief window between rotation and that next contact the
  server compares `sha1(der)` to `certificate_thumbprint` and, on mismatch,
  **skips the credential** (with a warning) — the MOF is never encrypted with a
  key the node no longer holds.
- **Single source of truth.** At registration/re-registration the certificate
  identity (`certificate_thumbprint`, `subject`, `issuer`, `notbefore`/`notafter`)
  is derived from the **presented mTLS certificate** (so `thumbprint ==
  sha1(certificate_der) == certificate_public_key` by construction), falling back
  to the node-declared `CertificateInformation` only when no certificate is
  presented (HTTP cleartext / validation disabled).

## Change: rename the helper `Convert-PasswordForDSC` → `Convert-DSCPassword`

The secret-encryption helper (in `powershell/DSCPullServer`) is renamed to
`Convert-DSCPassword` and folded into `DSCPullServer.psm1` (the standalone
`.ps1` was removed). It still emits a single-line
`[Encrypted]-----BEGIN CMS-----…-----END CMS-----` value ready to paste into a
PSD1. `Get-DSCPullServerReport` is restored (it had been clobbered during the
rename).

## Fix: `ConvertTo-Hashtable` string-tag resolution

`Compile-Configurations.ps1`'s `ConvertTo-Hashtable` was missing the
`if ($InputObject -is [string]) { return $InputObject }` branch, so a string tag
such as `OS='windows'` was parsed as `@{Length=7}` and resolved to `OS='7'`.
The branch is restored, matching the production `dsc-config` script.

## Docs

`doc/dscpull/security.md`, `doc/DatabaseSchema.md` (addition of
`certificate_der`), `doc/dscpull/configuration-repo.md`,
`doc/dscpull/protocol-implementation.md` and
`powershell/DSCConfigurationRepo/README.md` now describe the per-node
credential encryption, the certificate requirements (RSA + Document Encryption
EKU + data/key encipherment KeyUsage) and the rotation-stale behavior.

## Fix: scheduler configuration repo "run now" passes the secret certificate

The manual **Run** action for the `configuration_repo_sync` task
(`SchedulerRunConfigurationRepoAPIHandler`) built its `ConfigurationRepoConfig`
without `SecretCertificateFile` / `SecretCertificateThumbprint`, so a manual
sync compile would fail on any `[Encrypted]` value ("no secret-encryption
certificate is available") even though the certificate was correctly configured
and installed. It now passes both values, matching the scheduled worker and the
per-node registration compile paths.

## Fix: one failing node / configuration no longer aborts the whole compile

The compiler previously let any single node or configuration failure abort the
entire batch, so a single bad definition (e.g. a missing module, an unresolved
`[Encrypted]` value, a manifest mismatch) caused every other node to fail too.
`Compile-Configurations.ps1` now catches failures per node (legacy layout) and
per configuration (manifest layout), logs a warning for each one and continues,
then reports a count of failures at the end. The compile still succeeds as long
as at least one valid MOF is produced; a hard failure only occurs on a fatal
setup error (missing compiler script, no node context, etc.).

## Fix: scheduler task table auto-refresh

The scheduler page (`web/scheduler_config.js`) now refreshes the task table
immediately when a task is launched and auto-refreshes every **1 second**, so a
running task's status (`Running` -> `Success`/`Error`) and `last_run_at` update
live without a manual page reload. The table reuses the existing
`/api/v1/scheduler/tasks` endpoint; the assets are served from disk with
`Cache-Control: no-cache` so the browser picks up the change on next load.

## Impacted files

- `db/schema_sqlite.sql`, `db/schema_mssql.sql`
- `internal/db/agent_schema_ensure.go`, `internal/db/configuration_nodes.go`
- `handlers/dsc_node_auth.go`, `handlers/register.go`,
  `handlers/agent_config_compile.go`,
  `handlers/scheduler_config_api.go`
- `internal/service/configuration_repo.go`
- `internal/schema/appconfig.go`, `secret_key.go`
- `powershell/DSCPullServer/DSCPullServer.psm1`, `DSCPullServer.psd1`
- `powershell/DSCConfigurationRepo/scripts/Compile-Configurations.ps1`
- `powershell/DSCConfigurationRepo/README.md`
- `web/scheduler_config.js`
- `doc/dscpull/security.md`, `doc/dscpull/configuration-repo.md`,
  `doc/dscpull/protocol-implementation.md`, `doc/DatabaseSchema.md`
- `doc/release_v1.10.0.md`
