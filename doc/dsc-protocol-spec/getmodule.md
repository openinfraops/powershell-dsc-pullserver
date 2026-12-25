# GetModule — §3.7 (Version 2.0) & §3.2 (Versions 1.0/1.1)

> **Purpose.** The client retrieves a **module** (DSC resource) from the server.
> Two variants exist:
> - **v2.0 (§3.7)** — indexed by `ModuleName` + `ModuleVersion`;
> - **v1.0/1.1 (§3.2)** — indexed by `ConfigurationId` + `ModuleName` +
>   `ModuleVersion`.

---

## Variant v2.0 — §3.7

### 1. Summary

- **HTTP verb:** `GET`.
- **Resource:** `Modules(ModuleName={moduleName},ModuleVersion={moduleVersion})/ModuleContent`.
- **Content-Type:** `application/octet-stream`.
- **Request body:** none. **Response body:** BLOB (`ModuleData`).

### 2. Resource (URI)

```
Modules(ModuleName={moduleName},ModuleVersion={moduleVersion})/ModuleContent
```

- Description: « Get the module from the server. »
- Allowed verb: `GET` — « Gets the module from the server. »
- `ModuleName` defined in §2.2.3.2; `MODULEVERSION = *(DIGIT) [ "." *(DIGIT)]`.

#### Resource status codes

| Status code | Reason phrase | Description |
|---|---|---|
| 200 | OK | Request completed. |
| 400 | BAD REQUEST | The request could not be understood by the server due to malformed syntax. |
| 401 | NOT AUTHORIZED | The client is not authorized. |
| 404 | NOT FOUND | Used in cases where the resource is not found. |

#### Response headers

| Header | Usage | Value |
|---|---|---|
| `AgentId` | Required | §2.2.2.6 |
| `checksum` | Required | §2.2.2.2 |
| `checksumalgorithm` | Required | §2.2.2.3 |
| `protocolversion` | Required | §2.2.2.5 |

### 3. Syntax (ABNF)

```
DSC-GetModule-Request    =  DSC-GetModule-Req-Line DSC-GetModuleSetReq-Headers
DSC-GetModule-Req-Line   = "GET" SP Request-URI SP HTTP-Version CRLF
DSC-GetModuleRequest-URI-End = "Modules(ModuleName=" SQUOTE ModuleName SQUOTE ",ModuleVersion=" SQUOTE MODULEVERSION SQUOTE RBRACKET FSLASH "ModuleContent"
SQUOTE = %x27 ; '
ModuleName = ModuleName; as specified in section 2.2.3.2
MODULEVERSION = *(DIGIT) [ "." *(DIGIT)]
RBRACKET = %x29 ; )
FSLASH = %x2F ; /

DSC-GetModuleSetReq-Header-REQ    = Host
DSC-GetModuleSetReq-Header-OPT    = Connection
```

Response:

```
DSC-GetModule-Response  = Status-Line DSC-GetModuleResp-Headers DSC-GetModuleResp-Body
DSC-GetModuleResp-Header-REQ  = Content-Length / Content-Type / Checksum / ChecksumAlgorithm
DSC-GetModuleResp-Header-OPT  = Server
DSC-GetModuleResp-Body = ModuleData ; §3.7.5.1.1.2
```

#### Response status codes

| Status code | Description |
|---|---|
| 200 | Request completed. |
| 400 | Bad request. |
| 401 | Not authorized. |
| 404 | The resource is not found. |

### 5. Data model & processing rules (§3.7.5.1.1.3)

- **ModuleTable** (abstract):
  - `ServerAgentId`: the `AgentId` (§2.2.2.6).
  - `ServerModuleName`: the `ModuleName` (§2.2.3.2). **MUST NOT** be empty.
  - `ServerModuleVersion`: the `ModuleVersion` (§2.2.3.3).
  - `ServerModuleData`: BLOB.
- The server **MUST** match `ModuleName` with `ServerModuleName`, and
  `ModuleVersion` with `ServerModuleVersion`. Case-insensitive comparison (ordinal).
  For a `ServerAgentId`, the `ServerModuleName`/`ServerModuleVersion` combination is
  **unique**. A match → `200` + `ModuleData`; otherwise → `404`.
- **Checksum:** send `checksum`, `ChecksumAlgorithm`, `ProtocolVersion`; generation
  identical (hash + base16).
- **Timers / Initialization / Higher-Layer Triggered Events / Timer Events / Other
  Local Events: `None.`**

---

## Variant v1.0/1.1 — §3.2

### 1. Summary

- **HTTP verb:** `GET`.
- **Resource:** `Module(ConfigurationId={ConfigurationId},ModuleName={moduleName},ModuleVersion={moduleVersion})/ModuleContent`.
- **Content-Type:** `application/octet-stream`.
- **Legacy** variant (replaced by §3.7 in v2.0).

### 2. Resource (URI)

```
Module(ConfigurationId={ConfigurationId},ModuleName={moduleName},ModuleVersion={moduleVersion})/ModuleContent
```

- Allowed verb: `GET`.

### 3. Syntax (ABNF)

```
DSC-GetModuleRequest-URI-End = "Module(ConfigurationId=" SQUOTE CONFIGURATIONID SQUOTE
    ",ModuleName=" SQUOTE MODULENAME SQUOTE ",ModuleVersion=" SQUOTE MODULEVERSION SQUOTE RBRACKET FSLASH "ModuleContent"
```

- `CONFIGURATIONID = UUID`; `ModuleName` (§2.2.3.2); `ModuleVersion` (§2.2.3.3).

---

## Implementation notes (`go-dsc-pull`)

| Variant | Status | Detail |
|---|---|---|
| GetModule v2.0 | ✅ | `GET /PSDSCPullServer.svc/{module}/ModuleContent` |
| GetModule v1.0/1.1 | ❌ | Only the v2.0 format is served. |

- The response `Content-Type` is `application/octet-stream`, with `Checksum` +
  `ChecksumAlgorithm` + `ProtocolVersion: 2.0`.
- The `ModuleName`/`ModuleVersion` matching is case-insensitive (ordinal), per the
  spec.
- **Checksum encoding:** the module upload path (`module_upload.go`) writes the
  checksum as **uppercase hex** (BASE16, per §2.2.2.2), so modules uploaded through
  the standard path produce a spec-compliant `Checksum` response header. Only
  legacy or client-pushed rows may hold a base64 value; the handler compares the
  optional client-supplied `Checksum` query parameter leniently against whatever is
  stored.
- **Deviation — `AgentId` response header:** §3.7 marks `AgentId` as a Required
  response header. This server does **not** emit it: modules are served globally
  (`GET /PSDSCPullServer.svc/{module}/ModuleContent`) and the module resource carries
  no `agentId` in the path or request, so the server cannot produce a meaningful
  `AgentId`. The Windows LCM already knows its own AgentId (it sends it in the
  request), so this has no functional impact; it is a strict-conformance gap.
- **Deviation:** the server does not serve the legacy v1.x route (module indexed by
  `ConfigurationId`).
