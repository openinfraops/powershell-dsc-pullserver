# MS-DSCPM Protocol Implementation Status

This page records which operations of the **Microsoft Desired State Configuration Pull Model Protocol ([MS-DSCPM])** are implemented by `go-dsc-pull`, and how. The reference specification is the official MS-DSCPM document (rev. 10.0, 2024-04-23), published by Microsoft at <https://learn.microsoft.com/openspecs/windows_protocols/ms-dscpm/>. We do not bundle a copy in the repository because its redistribution terms were not verified.

> **Reference per-operation.** A line-by-line mapping of the protocol is maintained
> in [`../dsc-protocol-spec/`](../dsc-protocol-spec/README.md) — one file per
> operation (e.g. `registerdscagent.md`, `getdscaction.md`, …) plus a common
> reference for HTTP headers / URI parameters (`_common.md`) and the full JSON
> schema (`json-schema.md`). Use those files to verify wire-format alignment.

The **DSC Pull Server Protocol** lets a DSC node (LCM) register with a pull server, pull configurations and modules, report its status, query its own reports and rotate its client certificate. All DSC operations are versioned; this server implements the **Version 2.0** wire format for the operations it supports.

> **Reading the matrix:** ✅ = fully implemented; ⚠️ = partially implemented (only the 2.0 path, or a documented deviation); ❌ = not implemented.

---

## Operations matrix

The column "Tests" names the Go tests that prove each line; they send the requests through the real routes, on SQLite and on SQL Server. `TestDSCProtocol_FullCycle` chains the operations as a node does. The CI fails when a line that is implemented has no test, or when a name does not exist.

| Operation | Version | HTTP request | MS-DSCPM section (v20240423) | Status | Tests |
|---|---|---|---|---|---|
| **RegisterDscAgent** | 2.0 | `PUT` `/PSDSCPullServer.svc/{node}` | §3.9 | ✅ | `TestDSCProtocol_Register_OK`, `TestDSCProtocol_Register_BadSignature`, `TestDSCProtocol_Register_BracedAgentId`, `TestDSCProtocol_Register_SameCertificate`, `TestDSCProtocol_Register_WrongMethod` |
| **GetDscAction** | 2.0 | `POST` `/PSDSCPullServer.svc/{id}/GetDscAction` | §3.8 | ✅ | `TestDSCProtocol_GetDscAction_FirstPull`, `TestDSCProtocol_GetDscAction_UpToDate`, `TestDSCProtocol_GetDscAction_Outdated`, `TestDSCProtocol_GetDscAction_TwoConfigurations`, `TestDSCProtocol_GetDscAction_WrongCertificate`, `TestDSCProtocol_GetDscAction_UnknownNode` |
| **GetConfiguration** | 2.0 | `GET` `/PSDSCPullServer.svc/{node}/{config}/ConfigurationContent` | §3.6 | ✅ | `TestDSCProtocol_GetConfiguration_OK`, `TestDSCProtocol_GetConfiguration_ExactBytes`, `TestDSCProtocol_GetConfiguration_NotLinked`, `TestDSCProtocol_GetConfiguration_Unknown`, `TestDSCProtocol_GetConfiguration_WrongCertificate` |
| **GetConfiguration** | 1.0 / 1.1 | `GET` `/PSDSCPullServer.svc/Action(ConfigurationId=…)/ConfigurationContent` | §3.1 | ❌ | `TestDSCProtocol_V1_GetConfiguration` |
| **GetModule** | 2.0 | `GET` `/PSDSCPullServer.svc/{module}/ModuleContent` | §3.7 | ✅ | `TestDSCProtocol_GetModule_OK`, `TestDSCProtocol_GetModule_SpaceAfterComma`, `TestDSCProtocol_GetModule_Unknown` |
| **GetModule** | 1.0 / 1.1 | `GET` `/PSDSCPullServer.svc/Module(ConfigurationId=…,ModuleName=…,ModuleVersion=…)/ModuleContent` | §3.2 | ❌ | `TestDSCProtocol_V1_GetModule` |
| **GetAction** | 1.0 / 1.1 | `POST` `/PSDSCPullServer.svc/Action(ConfigurationId=…)/GetAction` | §3.3 | ❌ | `TestDSCProtocol_V1_GetAction` |
| **SendReport** | 2.0 | `POST` `/PSDSCPullServer.svc/{node}/SendReport` | §3.10 | ✅ | `TestDSCProtocol_SendReport_OK`, `TestDSCProtocol_SendReport_InvalidJSON`, `TestDSCProtocol_SendReport_WrongCertificate` |
| **GetReports** | 2.0 | `GET` `/PSDSCPullServer.svc/{node}/Reports(JobId=…)` | §3.11 | ✅ | `TestDSCProtocol_GetReports_ExactBytes`, `TestDSCProtocol_GetReports_SentAgain`, `TestDSCProtocol_GetReports_Unknown`, `TestDSCProtocol_GetReports_MissingJobId`, `TestDSCProtocol_GetReports_WrongCertificate` |
| **CertificateRotation** | 2.0 | `POST` `/PSDSCPullServer.svc/{node}/CertificateRotation` | §3.12 | ✅ | `TestDSCProtocol_Rotation_OK`, `TestDSCProtocol_Rotation_NotEnabled`, `TestDSCProtocol_Rotation_BadRequest`, `TestDSCProtocol_Rotation_ThumbprintInUse`, `TestDSCProtocol_Rotation_WrongCertificate` |
| **SendStatusReport** | 1.0 / 1.1 | `POST` `/PSDSCPullServer.svc/Node(ConfigurationId=…)/SendStatusReport` | §3.4 | ❌ | `TestDSCProtocol_V1_SendStatusReport` |
| **GetStatusReport** | 1.0 / 1.1 | `GET` `/PSDSCPullServer.svc/Node(ConfigurationId=…)/StatusReports` | §3.5 | ❌ | `TestDSCProtocol_V1_GetStatusReport` |

For an operation that is not implemented (❌), the test proves that the server refuses it and gives nothing.

Every implemented operation returns the **`ProtocolVersion: 2.0`** response header and responds with the status codes of the specification (e.g. `200`, `400`, `404`), with one difference:

> **Deviation from the spec: `401` and `403`.** The registration answers `401` when its signature is wrong. For the other operations, a certificate that no node has gets `401`, and the certificate of another node gets `403`. A client without a certificate is refused during the TLS handshake. An `AgentId` that is not known gets `403` too, not `404`: the server does not say which nodes exist.

---

## Message headers

| Header | Section | Status | Tests |
|---|---|---|---|
| `Content-Type` | §2.2.2.1 | ✅ `application/octet-stream` for a configuration and a module, `application/json` for the other answers | `TestDSCProtocol_GetConfiguration_OK`, `TestDSCProtocol_GetModule_OK`, `TestDSCProtocol_Register_OK`, `TestDSCProtocol_GetDscAction_FirstPull`, `TestDSCProtocol_SendReport_OK`, `TestDSCProtocol_GetReports_ExactBytes` |
| `Checksum` (response) | §2.2.2.2 | ✅ sent with a configuration and with a module | `TestDSCProtocol_GetConfiguration_OK`, `TestDSCProtocol_GetModule_OK` |
| `ChecksumAlgorithm` (response) | §2.2.2.3 | ✅ `SHA-256`, sent with a configuration and with a module | `TestDSCProtocol_GetConfiguration_OK`, `TestDSCProtocol_GetModule_OK` |
| `ConfigurationName` (request) | §2.2.2.4 | ❌ not read: the name of the address is used | — |
| `ProtocolVersion` (response) | §2.2.2.5 | ✅ `2.0`. The one of the request is not read | `TestDSCProtocol_Register_OK`, `TestDSCProtocol_GetDscAction_FirstPull`, `TestDSCProtocol_GetConfiguration_OK`, `TestDSCProtocol_GetModule_OK`, `TestDSCProtocol_SendReport_OK`, `TestDSCProtocol_GetReports_ExactBytes`, `TestDSCProtocol_Rotation_OK` |
| `AgentId` (request) | §2.2.2.6 | ❌ not read: the `AgentId` of the address is used, and checked with the client certificate | — |
| `Authorization` (request, `Shared`) | §2.2.2.7 | ✅ validated for registration (HMAC-SHA256 of the body with the registration key) | `TestDSCProtocol_Register_OK`, `TestDSCProtocol_Register_BadSignature` |
| `DSC-certificateRotation` (response) | §2.2.2.8 | ✅ emitted to nodes inside the renewal window (see below) | `TestDSCProtocol_Rotation_HeaderSent`, `TestDSCProtocol_Rotation_HeaderNotSent` |

> **Soft vs. strict validation of `AgentId` / `NodeName`.** Per §3.9 (`RegisterDscAgent`) the registration URI is `Nodes(AgentId='<AgentID>')` with `AgentID = UUID` (RFC 4122), and §2.2.2.6 describes the `AgentId` as a unique GUID (the §2.2.3.4 URI example renders it braced `{…}`, the §2.2.2.6 header example unbraced). By contrast `RegisterDscAgent.AgentInformation.NodeName` is `["string","null"]`: the schema does **not** require a node name. Whether the server rejects a malformed `AgentId` (not a well-formed UUID) or an empty/unsafe `NodeName` depends on `registration_validation_mode`: a **fresh 2.0.0 install validates strictly** (reject `400`, audited), while an **upgraded install keeps lax mode** (accept, write a `agent.register_validation` audit entry, mark the name unsafe and never compile it) until the administrator switches the mode. See [registration.md](registration.md#registration-process) and [security.md](security.md#re-registration-policy).

---

## Common URI parameters

| Parameter | Section | Status | Tests |
|---|---|---|---|
| `ConfigurationId` | §2.2.3.1 | ❌ only used by the versions 1.0 and 1.1 | `TestDSCProtocol_V1_GetAction`, `TestDSCProtocol_V1_GetConfiguration`, `TestDSCProtocol_V1_GetModule` |
| `ModuleName` | §2.2.3.2 | ✅ used for module downloads | `TestDSCProtocol_GetModule_OK`, `TestDSCProtocol_GetModule_Unknown` |
| `ModuleVersion` | §2.2.3.3 | ⚠️ used for module downloads. The specification accepts an empty version, this server answers `400` | `TestDSCProtocol_GetModule_OK`, `TestDSCProtocol_GetModule_Unknown`, `TestDSCProtocol_GetModule_MissingVersion` |
| `AgentId` | §2.2.3.4 | ✅ with or without braces, whatever the case | `TestDSCProtocol_Register_BracedAgentId`, `TestDSCProtocol_GetDscAction_UnknownNode` |
| `Checksum` | option of this server | ✅ `?Checksum=` on a module download: `400` when it is not the one of the module | `TestDSCProtocol_GetModule_Checksum` |

---

## GetReports (GET) — §3.11

The client retrieves one stored report by `JobId`:

```
GET /PSDSCPullServer.svc/Nodes(AgentId='<agentId>')/Reports(JobId='<jobId>')
```

- **Request:** no body (§3.11.5.1.1.1).
- **Response:** the **full report JSON** exactly as the client originally sent it via `SendReport` (the server stores the raw body in `reports.raw_json`). `Content-Type: application/json`, `ProtocolVersion: 2.0`. Status `200 OK`.
- **Authentication:** the node is bound to the `agentId` in the path (`verifyNodeCertBinding`) — the presented client certificate must match the stored thumbprint. Status codes `400`, `403`, `404` are returned as appropriate.

> **Deviation from the spec:** §3.11.5.1.1.2 describes the response as `ReportContent` (a blob). This server returns the stored `raw_json` byte-for-byte, which is the report `ReportContent` as sent by the client.

---

## CertificateRotation (POST) — §3.12

The client proactively rotates its certificate by publishing its **new** certificate. Per the MS-DSCPM "RotateCertificate request" schema (§3.12.5.1.1.1), the new certificate is wrapped under `RotationInformation`:

```
POST /PSDSCPullServer.svc/Nodes(AgentId='<agentId>')/CertificateRotation
Content-Type: application/json

{
  "RotationInformation": {
    "CertificateInformation": {
      "Thumbprint": "<new-thumbprint>",
      "Subject": "<new-subject>",
      "Issuer": "<new-issuer>",
      "NotBefore": "<new-notbefore>",
      "NotAfter": "<new-notafter>",
      "FriendlyName": "<friendly-name>",
      "PublicKey": "<base64>",
      "Version": 3
    }
  }
}
```

> **Compatibility:** the handler reads `RotationInformation.CertificateInformation` first (the spec-correct envelope), and falls back to a flat top-level `CertificateInformation` for backward compatibility with older clients. A missing `CertificateInformation` — in either location — returns `400 Bad Request`.

- **Response:** no body (§3.12.5.1.1.2 "Response Body: None"). Status **`201 Created`** on success.
- **Status codes:** `201` created (no body) · `400` malformed/missing `CertificateInformation`/`Thumbprint` · `403` cert-to-node binding failed, mTLS disabled (fail-closed), or rotation not enabled/unsolicited (the spec allows the server to reject a rotation it did not solicit) · `404` unknown node/job · `409` reserved for "rotation already in progress" (not currently produced).
- **State:** only `certificate_thumbprint`, `certificate_subject`, `certificate_issuer`, `certificate_notbefore`, `certificate_notafter`, `certificate_public_key`, `certificate_key_algorithm` and `force_cert_rotation` (reset to `0`) are updated; `state`, `registered_at`, `last_communication`, `has_error_last_report` and `deleted_at` are left untouched. `needs_recompile` is preserved when the certificate is unchanged, and set to `1` when the thumbprint is actually **replaced** (the MOF is encrypted with the node's certificate, so it must be recompiled with the new one).
- **Public key:** the `CertificateInformation.PublicKey` field (§3.12) is read and normalized to a PEM `PUBLIC KEY` plus a key-algorithm label (`RSA`/`ECDSA`/`Ed25519`), stored in `certificate_public_key` / `certificate_key_algorithm`. **Observed wire format (Windows LCM):** the field is `<base64>;<OID-algorithm>` — e.g. `MIIBCgKCAQEA…QIDAQAB;1.2.840.113549.1.1.1` (`1.2.840.113549.1.1.1` = rsaEncryption), where the base64 part is a **PKCS#1 `RSAPublicKey`** (`SEQUENCE { INTEGER modulus, INTEGER exponent }`), not a PKIX `SubjectPublicKeyInfo`. The parser therefore tries `x509.ParsePKIXPublicKey` (EC/Ed25519) then `x509.ParsePKCS1PublicKey` (RSA), on the base64 part, ignoring the trailing `;OID`. If the field is absent or not parseable, the previous value is kept (the next node re-registration refreshes it from the presented certificate). These columns are **informational only** — per-node secret encryption is implemented via `agents.certificate_der` (captured separately), not via `certificate_public_key`.

### Soliciting a rotation (DSC-certificateRotation header)

Per §2.2.2.8, the header `DSC-certificateRotation: True` is a **`MAY`** and the server decides when to send it. This server emits it **when the node's certificate is inside the DB-configured renewal window**:

- The **database setting** `dsc_settings.certificate_rotation_enabled` (default `0`, **opt-in**) turns the feature on.
- `dsc_settings.certificate_renewal_days` (default `30`) defines the window: the server starts soliciting rotation when the node's `certificate_notafter` is within N days (or already expired).
- An **admin can force** a specific node to rotate on its next cycle (the "renew now" button on the node page, or the API `POST` / `DELETE /api/v1/agents/{id}/rotate-certificate`). This raises `agents.force_cert_rotation`, making the server emit the header **regardless** of the window and of the global enable flag. The flag is cleared automatically once the rotation succeeds.
- The header is added to node-scoped responses (`GetDscAction`, `ConfigurationContent`, `SendReport`). It is **not** emitted on `CertificateRotation`, registration, or `ModuleContent` responses (the latter has no node identifier in its URL).

See [DSC Security](security.md) for the "when" details and the security model of the rotation endpoint. The settings are adjustable at runtime through the admin API `GET`/`PUT /api/v1/dsc/settings`.

### End-to-end renewal flow

1. **Decision.** On each node-scoped pull, `maybeSetCertificateRotationHeader` decides whether to solicit a rotation. It reads `agents.force_cert_rotation` and `agents.certificate_notafter`, then emits the header when either:
   - the node is **force-flagged** (`force_cert_rotation = 1`, admin override), or
   - `certificate_rotation_enabled` is on **and** `certificate_notafter` is within `certificate_renewal_days` days (or already expired).
2. **Solicitation.** The header `DSC-certificateRotation: True` is added to the response (`GetDscAction`, `ConfigurationContent`, `SendReport`).
3. **Client action.** The LCM, seeing the header, sends `POST .../CertificateRotation` with its **current** certificate wrapped in `RotationInformation.CertificateInformation`.
4. **Store.** The server updates the `agents` certificate columns and **clears** `force_cert_rotation`, answers `201 Created`.

> **Windows LCM caveat.** On Windows, `CertificateRotation` is **not** available on older releases (Product Behavior `<17>`: Windows 7 / Server 2008 R2 / 2012 / 8.1 / 2012 R2 / Win10). And even where it is supported, the LCM does **not** mint a fresh certificate by itself — it publishes the certificate it already has. A real rollover is therefore driven by the certificate lifecycle on the node (auto-enrolment / GPO / manual install), and the **re-registration** `Set-DscLocalConfigurationManager -Path <LCMConfig>` completes the handshake. `CertificateRotation` is best understood as "sync the node's current thumbprint to the server" rather than a self-service renewal.

### Observability

Every rotation decision and result is written to **both** sinks:
- the standard logger (`log.Printf`, the process `stdout`/`stderr`), and
- the log file via `logs.WriteLogFile` (`dsc-pull-server.log`).

Lines are prefixed `[CERTROTATION]`, e.g.:

```
[CERTROTATION] Soliciting certificate rotation for agentId="946D6360-...": forced by admin (force_cert_rotation=1)
[CERTROTATION] Rotated certificate for agentId="946D6360-...": new thumbprint=<sha1>
[CERTROTATION] Failed to read agent "..." for rotation decision: <err>
```

---

## Not implemented (known gaps)

- **`SendStatusReport` / `GetStatusReport` (v1.0 / 1.1):** these legacy report endpoints are not exposed. The LCM should use `SendReport` / `GetReports` (v2.0).
- **`GetConfiguration`, `GetModule` and `GetAction` (v1.0 / 1.1):** their addresses have a `ConfigurationId`, and the server has no route for them. A node that only speaks v1.x is refused.
- **Version negotiation:** the specification has none. The server does not read the `ProtocolVersion` of the request, and always answers in the v2.0 format.

---

## Product behavior notes

The following MS-DSCPM **Product Behavior** notes apply to this server's supported matrix:

- `<5>` (§2.2.2.8) — `DSC-certificateRotation` is a server `MAY`: implemented, controlled by the DB setting.
- `<16>` (§3.11) — `GetReports` is not available on Windows Server 2008 R2 / 2012 / 2012 R2 (LCM limitation, not server-side).
- `<17>` (§3.12) — `CertificateRotation` is not available on Windows 7 / Server 2008 R2 / 2012 / 8.1 / 2012 R2 / Windows 10 (LCM limitation, not server-side).
