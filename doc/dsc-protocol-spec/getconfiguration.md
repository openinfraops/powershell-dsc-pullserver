# GetConfiguration — §3.6 (Version 2.0) & §3.1 (Versions 1.0/1.1)

> **Purpose.** The client retrieves the **configuration MOF** from the server. It is
> a binary download (BLOB). Two variants exist:
> - **v2.0 (§3.6)** — indexed by `AgentId` + `ConfigurationName`;
> - **v1.0/1.1 (§3.1)** — indexed by `ConfigurationId` + `ConfigurationName`.

---

## Variant v2.0 — §3.6

### 1. Summary

- **HTTP verb:** `GET`.
- **Resource:** `Nodes(AgentId={AgentId})/Configurations(ConfigurationName={ConfigurationName})/ConfigurationContent`.
- **Content-Type:** `application/octet-stream`.
- **Request body:** none.
- **Response body:** BLOB (`Configuration`).

### 2. Resource (URI)

```
Nodes(AgentId={AgentId})/ Configurations(ConfigurationName={ConfigurationName})/ConfigurationContent
```

- Description: « Gets the configuration from the server. »
- Allowed verb: `GET` — « Gets the configuration from the server. »
- `AGENTID = UUID ; [RFC4122]`; `CONFIGURATIONNAME` defined in §2.2.2.4.

#### Request header

| Header | Usage | Value |
|---|---|---|
| `ProtocolVersion` | Required | §2.2.2.5 |

#### Resource status codes

| Status code | Reason phrase | Description |
|---|---|---|
| 200 | OK | Returned when the request is completed. |
| 400 | BAD REQUEST | The request could not be understood by the server due to malformed syntax. |
| 401 | UNAUTHORIZED | The client is not authorized. |
| 404 | NOT FOUND | Returned when the resource is not found. |

#### Response headers

| Header | Usage | Value |
|---|---|---|
| `checksum` | Required | §2.2.2.2 |
| `checksumalgorithm` | Required | §2.2.2.3 |
| `configurationname` | Optional | §2.2.2.4 |
| `protocolversion` | Required | §2.2.2.5 |

### 3. Syntax (ABNF)

```
DSC-GetConfiguration-Request    =  DSC-GetConfiguration-Req-Line DSC-GetConfigurationSetReq-Headers
DSC-GetConfiguration-Req-Line   = "GET" SP Request-URI SP HTTP-Version CRLF
DSC-GetConfigurationRequest-URI-End = "Nodes(AgentId=" SQUOTE AGENTID SQUOTE RBRACKET FSLASH (ConfigurationName=" SQUOTE CONFIGURATIONNAME SQUOTE RBRACKET FSLASH "ConfigurationContent"
SQUOTE = %x27 ; '
RBRACKET = %x29 ; )
FSLASH = %x2F ; /
AGENTID = UUID ; [RFC4122]
CONFIGURATIONNAME as defined in section 2.2.2.4

DSC-GetConfigurationSetReq-Header-REQ    = Host
DSC-GetConfigurationSetReq-Header-OPT    = Connection / ConfigurationName
```

Response:

```
DSC-GetConfiguration-Response  = Status-Line DSC-GetConfigurationResp-Headers DSC-GetConfigurationResp-Body
DSC-GetConfigurationResp-Header-REQ  = Content-Length / Content-Type / Checksum / ChecksumAlgorithm
DSC-GetConfigurationResp-Header-OPT  = Server
DSC-GetConfigurationResp-Body = Configuration ; §3.6.5.2.2
```

#### Response status codes

| Status code | Description |
|---|---|
| 200 | Request completed. |
| 400 | Bad request. |
| 401 | Not authorized. |
| 404 | The resource is not found. |

### 5. Data model & processing rules (§3.6.5.2.3)

- **ConfigurationTable** (abstract) — each entry contains:
  - `ServerAgentId`: unique combination of the `AgentId` (§2.2.3.4) and the
    `ConfigurationName` (§2.2.2.4). The `AgentId` **MUST NOT** be empty.
  - `ServerConfigurationData`: a BLOB passed as-is to the higher layers.
- The server **MUST** match the `AgentId` from the URL and, if present, the
  `ConfigurationName` header with `ServerAgentId`. Comparison is **case-insensitive**
  (ordinal). A match → `200` + `ServerConfigurationData`; no match → `404`.
- **Checksum:** the server **MUST** send `checksum` and `ChecksumAlgorithm`, and
  **MUST** send `ProtocolVersion`. Generation: hash the response body with
  `ChecksumAlgorithm` ([RFC4634] §4.1) then base16-encode ([RFC4648] §8).
- **Timers / Initialization / Higher-Layer Triggered Events / Timer Events / Other
  Local Events: `None.`**

---

## Variant v1.0/1.1 — §3.1

### 1. Summary

- **HTTP verb:** `GET`.
- **Resource:** `Action(ConfigurationId={ConfigurationId})/ConfigurationContent`.
- **Content-Type:** `application/octet-stream`.
- **Request body:** none. **Response body:** BLOB (`Configuration`).
- This is the **legacy** variant (replaced by §3.6 in v2.0).

### 2. Resource (URI)

```
Action(ConfigurationId={ConfigurationId})/ConfigurationContent
```

- Allowed verb: `GET` — « Gets the configuration from the server. »
- `CONFIGURATIONID = UUID ; [RFC4122]`.

#### Request header

| Header | Usage | Value |
|---|---|---|
| `ConfigurationName` | Optional | §2.2.2.4 |

#### Resource status codes

| Status code | Reason phrase | Description |
|---|---|---|
| 200 | OK | Returned when the request is completed. |
| 400 | BAD REQUEST | The request could not be understood by the server due to malformed syntax. |
| 404 | NOT FOUND | Returned when the resource is not found. |

### 3. Syntax (ABNF)

```
DSC-GetConfiguration-Request    =  DSC-GetConfiguration-Req-Line DSC-GetConfigurationSetReq-Headers
DSC-GetConfiguration-Req-Line   = "GET" SP Request-URI SP HTTP-Version CRLF
DSC-GetConfigurationRequest-URI-End = "Action(ConfigurationId=" SQUOTE CONFIGURATIONID SQUOTE RBRACKET FSLASH "ConfigurationContent"
SQUOTE = %x27 ; '
RBRACKET = %x29 ; )
FSLASH = %x2F ; /
CONFIGURATIONID = UUID ; [RFC4122]

DSC-GetConfigurationSetReq-Header-REQ    = Host
DSC-GetConfigurationSetReq-Header-OPT    = Connection / ConfigurationName
```

Response:

```
DSC-GetConfiguration-Response  = Status-Line DSC-GetConfigurationResp-Headers DSC-GetConfigurationResp-Body
DSC-GetConfigurationResp-Header-REQ  = Content-Length / Content-Type / Checksum / ChecksumAlgorithm
DSC-GetConfigurationResp-Header-OPT  = Server
DSC-GetConfigurationResp-Body = Configuration ; §3.1.5.1.1.2
```

#### Response status codes

| Status code | Description |
|---|---|
| 200 | Request completed. |
| 400 | Bad request. |
| 404 | The resource is not found. |

### 5. Data model & processing rules (§3.1.5.1.1.3)

- **ConfigurationTable** (abstract):
  - `ServerConfigurationId`: unique combination `ConfigurationId` (§2.2.3.1) +
    `ConfigurationName` (§2.2.2.4). The `ConfigurationId` **MUST NOT** be empty.
  - `ServerConfigurationData`: BLOB.
- The server **MUST** match the `ConfigurationId` from the URL and, if present, the
  `ConfigurationName` header. Case-insensitive comparison. → `200`/`404`.
- **Checksum:** send `checksum` and `ChecksumAlgorithm`; generation identical to
  v2.0.
- **Timers / Initialization / Higher-Layer Triggered Events / Timer Events / Other
  Local Events: `None.`**

---

## Implementation notes (`go-dsc-pull`)

| Variant | Status | Detail |
|---|---|---|
| GetConfiguration v2.0 | ✅ | `GET /PSDSCPullServer.svc/{node}/{config}/ConfigurationContent` |
| GetConfiguration v1.0/1.1 | ❌ | `Action(ConfigurationId=…)/ConfigurationContent` has no route: the request is refused. |

- The response `Content-Type` is `application/octet-stream`, with `Checksum`,
  `ChecksumAlgorithm` (`SHA-256`) and `ProtocolVersion: 2.0`.
- The `AgentId`/`ConfigurationName` matching is case-insensitive (ordinal), per the
  spec.
- **Deviation:** a certificate that is missing, or that is not the one of the node, gets `403`, not `401`.
