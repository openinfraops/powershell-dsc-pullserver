# Node Registration

This page explains how to register nodes (agents) with the DSC Pull Server.

## Registration Process

![Decisions of the server when a node registers](../img/diagrams/registration.png)

1. **Obtain the registration key:**
   - The registration key is defined in the `config.json` file under the `dsc_pullserver` section (option: `registrationKey`).

   > You can pre-register an agent using the web interface or API before configuring the LCM on the agent side. This allows you to add tags, link a configuration in advance, or set other metadata for the agent. **Pre-enrollment is an admin-only operation** (`POST /api/v1/agents/preenroll`): a plain `user`-role account gets `403`. The tags supplied during pre-enrollment are audited (actor, source IP, applied tags). The name of an active node is refused (`409`, 2.0.2): move the node to the trash first.

   > **Nodes cannot tag themselves.** The DSC registration/re-registration endpoint (`PUT /PSDSCPullServer.svc/{node}`) never parses or stores tag fields from the node payload. Tags can only be set by an admin, via pre-enrollment, or by token/policy rules — never by a node during registration. A node therefore cannot assign itself e.g. `environment=prod`.

   > Validation of `AgentId` / `NodeName` is controlled by `registration_validation_mode`. A **fresh 2.0.0 installation uses `strict`**: an invalid value is rejected with HTTP 400. An **upgraded installation keeps `lax`**: the registration is accepted, but the node is marked unsafe and is never compiled until corrected. Switch to `strict` once the fleet is clean. See [security](security.md#re-registration-policy) and [protocol implementation](protocol-implementation.md#message-headers).

2. **Agent configuration:**
   - Configure your DSC agent to use the server URL and provide the registration key during registration.
      - Example agent configuration (LCM) for DSC Pull:
      
         The Local Configuration Manager (LCM) on Windows nodes is configured via a MOF file or PowerShell script. Here is a sample configuration for DSC Pull with reporting enabled:
      
         ```powershell
         [DSCLocalConfigurationManager()]
         Configuration LCMConfig {
            Node "localhost" {
               Settings {
                  RefreshMode = "Pull"
                  RefreshFrequencyMins = 30
                  ConfigurationMode = "ApplyAndMonitor"
                  ConfigurationModeFrequencyMins = 15
                  RebootNodeIfNeeded = $true
               }
               ConfigurationRepositoryWeb PullSrv {
                  ServerURL = "https://your-server:8484/PSDSCPullServer.svc"
                  RegistrationKey = "AnyString"
               }
               ReportServerWeb PullReport {
                  ServerURL = "https://your-server:8484/PSDSCPullServer.svc"
                  RegistrationKey = "AnyString"
               }
            }
         }
         LCMConfig
         Set-DscLocalConfigurationManager -Path ./LCMConfig
         ```
      
- `ReportServerWeb`: URL for reporting to the DSC Pull Server.
    > Note: For now, the path must include `PSDSCPullServer.svc` (the official Microsoft service URL is retained). This requirement may be revisited in the future to allow custom endpoints.
- `DownloadManagerCustomData`: Contains the server URL and registration key.
- `RefreshMode`: Set to "Pull" for DSC Pull mode.
- `RefreshFrequencyMins`: How often the node checks for new configurations.
- `ConfigurationMode`: "ApplyAndMonitor" enables reporting.
- `ConfigurationModeFrequencyMins`: How often the node applies and monitors configuration.
- `RebootNodeIfNeeded`: Allows automatic reboot if required.
      
             Apply this configuration using PowerShell to set up the LCM for DSC Pull and reporting.

### Example: Configuration with ConfigurationRepositoryWeb and ReportServerWeb

Here is a typical LCM configuration using ConfigurationRepositoryWeb and ReportServerWeb blocks:

```powershell
[DSCLocalConfigurationManager()]
Configuration PullLCMConfig {
   Node "localhost" {
      Settings {
         RefreshMode = "Pull"
         ConfigurationMode = "ApplyOnly"
      }
      ConfigurationRepositoryWeb PullSrv {
         ServerURL = "http://127.0.0.1:8080/PSDSCPullServer.svc"
         AllowUnsecureConnection = $true
         RegistrationKey = "Test"
      }
      ReportServerWeb PullReport {
         ServerURL = "http://127.0.0.1:8080/PSDSCPullServer.svc"
         AllowUnsecureConnection = $true
      }
   }
}
PullLCMConfig
Set-DscLocalConfigurationManager -Path ./PullLCMConfig
```

- `ConfigurationRepositoryWeb`: Defines the pull server endpoint and registration key for configuration retrieval.
- `ReportServerWeb`: Defines the endpoint for reporting compliance and status.
- `AllowUnsecureConnection`: Set to `$true` to allow HTTP (not recommended for production).
- `ServerURL`: Must include `PSDSCPullServer.svc`.
- `RegistrationKey`: Must match the server configuration.

> Note: Using HTTP is only suitable for testing or isolated environments. Always use HTTPS in production for security.

3. **Certificate requirements:**
- Client certificate validation is controlled by `enable_client_cert_validation` in `config.json` (`dsc_pullserver` section). When `true`, the DSC endpoint **always** requires a client certificate.
- `bypass_ca_validation` only controls the **CA/chain validation** of that certificate, not whether it is required:
  - `bypass_ca_validation: true` → any certificate is accepted at the TLS layer; the node is identified **only** by its **enrolled thumbprint** (self-signed node certificates work). Classic DSC model.
  - `bypass_ca_validation: false` → the certificate chain/signature is additionally validated against the **OS system trust store** (`RequireAndVerifyClientCert`), and the enrolled thumbprint is still checked. No extra config field is needed.
- HTTPS is required to present a client certificate. In pure HTTP mode (`enable_https: false`) no certificate is negotiated, so the endpoints are unauthenticated at the transport level — only use for testing/isolated networks.

> ⚠️ **`bypass_ca_validation: false` also applies to the registration endpoint.**
> The `RequireAndVerifyClientCert` policy is set at the **whole DSC listener** level (`main.go`), including the registration route `PUT /PSDSCPullServer.svc/{node}`. In this mode the TLS handshake happens **before** the registration-key (HMAC) step, so **a node that presents a self-signed certificate cannot register at all** — the TLS handshake is rejected. To use `bypass_ca_validation: false` in production, every node must present a certificate issued by a CA that is trusted by the server's OS trust store (e.g. your internal PKI). If you rely on self-signed node certificates, keep `bypass_ca_validation: true`.

#### Certificate renewal / rollover

The node's certificate information (thumbprint, subject, issuer, `notBefore`/`notAfter`) is captured **at registration** and stored in the `agents` table. **Single source of truth:** when a certificate is presented at the TLS handshake, the server derives the stored identity from the **presented certificate** (`thumbprint == sha1(raw)`); the `RegistrationInformation.CertificateInformation` block is used only as a fallback when no certificate is presented (HTTP cleartext / validation disabled). When a node's certificate is renewed, the node **re-registers** with the pull server (same registration endpoint, same registration key): the stored certificate information is refreshed and the new thumbprint becomes the one checked by the middleware. **The re-registration policy applies first**: with the default settings, a persistent node that presents a new certificate is refused (`403`). See [Renew the certificate of a persistent node](security.md#renew-the-certificate-of-a-persistent-node).

> **Backend behaviour on re-registration (both SQLite and MSSQL):**
> - A **new** agent (first enrollment) is **inserted** with `state = pending_apply`.
> - An **already-registered** agent (e.g. certificate renewal) is **updated in place**: `node_name`, `lcm_version`, `registration_type` and the certificate fields (`certificate_thumbprint`, `certificate_subject`, `certificate_issuer`, `certificate_notbefore`, `certificate_notafter`) are refreshed, while `state`, `last_communication`, `has_error_last_report` and `registered_at` are preserved. `needs_recompile` is preserved when the certificate is unchanged, and set to `1` when the thumbprint is actually **replaced** (the compiled MOF is encrypted with the node's certificate, so it must be recompiled with the new one).

> **Re-registration policy.** A node marked **persistent** (`agents.persistent = 1`, set via the admin API `PUT /api/v1/agents/{id}/persistent`) is subject to the re-registration policy (`dsc_settings.reregistration_mode`, default `deny`) on re-registration: depending on the mode the re-registration is **rejected** (`deny`), **held for admin approval** (`approval`: the node keeps its current identity, the new one is served nothing until approved), **accepted only with the same certificate** (`proof`), **accepted only within an admin-opened window** (`window`), or **unconditionally accepted** (`allow`). A **non-persistent** (ephemeral) node is gated by `ephemeral_reregistration_mode` (default `approval`, i.e. held until an admin approves it). New enrollments and `TEMP-*` migrations are not gated. See [Security](security.md#re-registration-policy).

> **Compilation at enrollment (R16).** When `compile_configuration_on_node_registration` is enabled, a brand-new node is compiled **only if it is not quarantined** — i.e. only if it already has a tag that classifies it into a ring (or a forced assignment). A genuinely new node carries no tag, so it is placed in **Quarantine** at enrollment and is **not** compiled at registration (it is not served, so compiling is wasted work and would pass the node-declared `node_name` to the compiler). It is compiled **on release**: when an admin tags it (lifted from quarantine) the tag handler refreshes the membership and triggers the recompile. See [Security](security.md#deployment-ring-membership-the-node-name-is-not-a-security-boundary-r3).

4. **Successful registration:**
- Upon successful registration, the agent will appear in the web interface and can receive configurations.

## Troubleshooting

- Check server logs for registration errors.
- Ensure the registration key matches the value in config.json.
- Verify network connectivity and certificate validity.

---

> For advanced scenarios (SAML, JWT, custom roles), see the authentication and security documentation.
