# DSC Configuration Repository

This directory is a starter repository layout. In production, put these files in a dedicated Git repository and point the pull server configuration at its clone URL and branch.

> **For a fleet, start from [`doc/example/dsc/repository`](../../doc/example/dsc/repository)**, which uses the `definitions` layout. The manifest layout of this directory is not compiled node by node when the server synchronises several nodes, and its `Match` selectors then fail. See [DSC configuration examples](../../doc/dscpull/dsc-examples.md).

## Layout

- The compiler also detects the historical `configs/definitions` + `configs/configurations` layout. It then loads the PSD1 files under `definitions/os`, `environnement`, `hostgroup`, `application` and `node`, and merges them in this order: OS, environment, hostgroups, application, component, node. Entries with the same `function::resource` key and the same `Name` are overridden by the next layer.
- `configurations/*.psd1` declares a layer for a configuration family: `ConfigurationName`, `Priority`, optional `Match` tag selectors, module, optional `RequiredModules`, function name, and parameter data.
- `modules/*.psm1` contains the DSC `Configuration` functions.
- `scripts/Compile-Configurations.ps1` selects matching layers, sorts by ascending `Priority` then `Name`, merges parameter data recursively, and writes one canonical MOF per configuration family.

Layers for a family must use the same PowerShell module and `Configuration` function. Later layers override scalar values and entries with the same `Name` in arrays. Resource data is grouped under keys formatted as `function::DscResource`, for example `default::WindowsFeature`; the function prefix dispatches to a PowerShell function in the module, and the resource suffix describes the DSC resource type that function declares. Use the `Match` keys `OS`, `Environnement`, `Hostgroup`, `Application`, `Composant`, and `NodeName` to align selectors with node tags. An omitted or empty `Match` applies as a base layer. Assign the `ConfigurationName` to agents.

## Requirements

Run the pull server on Windows with PowerShell 7 (`pwsh`) installed. Git transport and checkout are implemented in Go with `go-git`; a separate `git.exe` installation is not required. The service account needs network access to the repository and write access to the configured checkout directory. DSC resources referenced by a configuration must be available to that same PowerShell installation. Declare them in each manifest's `RequiredModules`; the compiler imports those modules before importing the PSM1. The example uses `RequiredModules = @('cChoco')`, which must be installed on the server before compiling its Sources and Packages groups.

The compiler script is executable code from the configured repository. Only use a trusted repository and protect its write permissions. Public HTTPS and local repositories need no extra credentials. For private repositories, `go-git` needs an explicitly configured authentication method; it does not automatically use Git Credential Manager or the Windows SSH agent. Do not embed credentials in the repository.

## Scheduler administration

Configure the repository URL, branch, checkout path, compiler script, PowerShell executable, synchronization interval, and optional compile-on-registration behavior from the admin Scheduler page. These values are persisted in the `configuration_repo_settings` database table. Relative checkout paths resolve from the server executable directory. The sync task runs asynchronously at startup and then at the configured interval. Administrators can also run it from the Scheduler page or `POST /api/v1/scheduler/configuration-repo/run`.

When compile-on-registration is enabled, a new agent compiles its assigned configuration names using a temporary JSON context containing the node name, assigned configuration names, and server-side tags. The compiler selects matching layers and overrides the merged `NodeName` parameter with the registering node's name. If no configuration is assigned, the node name is used as the configuration name. Existing agents that re-register do not trigger this behavior.

For the historical layout, the node tags must include `OS`, `Environnement`, `Application`, `Composant`, and `Hostgroup` (one or more values); aliases such as `OperatingSystem`, `Environment`, and `Component` are accepted. Hostgroups may also be supplied as a comma- or semicolon-separated value. This console stores generic tags and does not infer these values from the legacy infrastructure database, so populate the tags before compiling. The scheduler refresh compiles one node-specific MOF for each registered node and associates the MOF name with its agent; DSC checks the generated MOF checksum on its next poll.

## Secrets (`[Encrypted]`)

Secrets must never be stored in plain text in a PSD1 committed to git. Use the `[Encrypted]<blob CMS>` format, analogous to Puppet/Hiera encryption: the value is encrypted with the **public** certificate, and only holders of the **private** certificate (the pull server) can decrypt it.

### Generate the key

On the pull server, run:

```
.\DSC-Admin-Console.exe init-secret-key
```

This creates a self-signed X.509 certificate `CN=dsc-secret-encryption`, installs it in `Cert:\LocalMachine\My` (with its private key) and exports the public certificate as a `.cer`. The terminal displays the thumbprint (SHA1) to report in `config.json`:

```json
"dsc_pullserver": {
  "secret_certificate_file": "dsc-secret-encryption.cer",
  "secret_certificate_thumbprint": "AABBCCDDEEFF00112233445566778899AABBCCDD"
}
```

The `.cer` file (public certificate) can be shared/copied; it only allows encryption. The private key stays in the server store. **Regenerating the key invalidates the `[Encrypted]` values already produced**: you must then re-encrypt them with the new certificate.

### Encrypt a value

The `DSCPullServer` module provides the `Convert-DSCPassword` helper:

```powershell
Convert-DSCPassword -Value 'P@ssw0rd!' -PublicKeyPath .\dsc-secret-encryption.cer
# -> '[Encrypted]-----BEGIN CMS-----MIIBnw...-----END CMS-----'  (single line)
```

Paste the output as the **value** of a parameter in the PSD1 (committed to git):

```powershell
Parameters = @{
    # ...
    'default::MyResource' = @(
        @{ Name = 'MyResource'; PSDscAllowPlainTextPassword = $false; Password = '[Encrypted]<MIAG...>' }
    )
}
```

### Decryption at compile time (operator secret, layer 1)

`Compile-Configurations.ps1` receives `-PublicKeyPath <path .cer>` (visible argument) and reads the thumbprint via the `DSC_SECRET_CERT_THUMBPRINT` environment variable. The server provides both automatically from the `config.json` settings. When a parameter starts with `[Encrypted]`, the compiler decrypts it (`Unprotect-CmsMessage`) with the operator's private certificate (`dsc-secret-encryption`) and converts it to `[SecureString]`. Values not prefixed with `[Encrypted]` are left as-is. If an `[Encrypted]` value is encountered without an available decryption certificate, the compilation deliberately fails.

### Encrypting the credential in the MOF (node certificate, layer 2)

Once the secret is decrypted, `Compile-Configurations.ps1` passes the **node certificate** (public key, as `CertificateFile`) into the DSC `ConfigurationData` via the `-ConfigurationData` parameter:

```powershell
-ConfigurationData @{ AllNodes = @(@{ NodeName = $nodeName; CertificateFile = <path .cer> }) }
```

DSC then uses this certificate to encrypt every `[PSCredential]`/`[SecureString]` in the **MOF** (CMS envelope). The node, holder of the corresponding **private key**, can decrypt it at application time.

**Certificate source: stored in the database, not a file path.** The server keeps the **DER** of the node certificate (base64) in `agents.certificate_der`, retrieved at mTLS registration time. The compiler receives this DER in the node context (`certificate_der`), writes it to a temporary `.cer` and uses it as `CertificateFile`. No path is provided by the caller; the temporary `.cer` is deleted at the end of the compilation (the public key values remain in the database, only the path is internal to the compiler).

**Certificate requirements for encryption.** DSC only encrypts a `[PSCredential]` in the MOF with an **RSA** certificate (`1.2.840.113549.1.1.1`) carrying the "Document encryption" EKU (`1.3.6.1.4.1.311.80.1`) **and** whose **Key Usage** attribute (KeyUsage, OID `2.5.29.15`) contains **`Data Encipherment` (DataEncipherment) OR `Key Encipherment` (KeyEncipherment)**. A certificate with only `DigitalSignature` (0x80) — even with correct RSA + EKU — **fails** the DSC compilation ("Unable to use the certificate ... for encryption"). `New-SelfSignedCertificate` applies `KeyEncipherment, DigitalSignature` (0xa0) by default, which is suitable.

If the node certificate is not usable (non-RSA, no EKU, KeyUsage without encryption, or absent), `Test-CertificateForDSCEncryption` returns `$false` and the compiler **removes the credentials** from the configuration: the MOF is then compiled in **anonymous access** (no failure), per the "ignore credential" choice.

**Certificate rotation.** `certificate_der` is refreshed at node **registration** (re-registration), then **resynchronized** as soon as the node next presents itself to the server with its current certificate (cert↔node binding check). During a **forced rotation** (`CertificateRotation`), the certificate presented at TLS is the **old** one (the new one only arrives as SPKI in the body), so `certificate_der` briefly remains the old one. The server then compares `sha1(certificate_der)` to `certificate_thumbprint`: on mismatch, the compiler **ignores the credential** (with a warning) until the node next presents the new certificate — to avoid encrypting the MOF with a key the node no longer holds.
