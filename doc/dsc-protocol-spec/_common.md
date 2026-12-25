# Common: transport, HTTP headers, URI parameters

Cross-cutting reference for the MS-DSCPM protocol (§2). Every operation relies on
these definitions. Section numbers refer to the 2024-04-23 revision.

---

## 2.1 Transport (§2.1)

- The protocol uses **HTTP 1.1** ([RFC2616]) as the transport layer.
- **No TCP port is reserved** for this protocol. Port **80** is commonly used
  (many HTTP proxy servers only forward HTTP traffic that uses port 80).
- The protocol uses HTTP access authentication ([RFC2616] §11).
- Common data types: **None.** — Namespaces: **None.**

## 1.7 Versioning and capability negotiation (§1.7)

**None.** There is no formal version negotiation. The version is carried by the
`ProtocolVersion` header, whose value is hardcoded to `2.0` (§2.2.2.5). A v2.0
server therefore serves v2.0 clients; v1.x clients that only speak
`GetConfiguration`/`GetModule` receive the v2.0 response.

---

## 2.2.2 HTTP headers (§2.2.2)

The protocol uses the existing headers from [RFC2616]. Unless stated otherwise,
the headers defined here are used in both **request** and **response** messages. A
header not defined in this section (or out of context — e.g. a request-only header
received in a response) is interpreted per [RFC2616]. Syntax is expressed in
**ABNF** ([RFC4234]).

| Header | Section | Type | Usage | Example (spec) |
|---|---|---|---|---|
| `Content-Type` | §2.2.2.1 | Header | GET/POST body | `application/octet-stream` · `application/json;charset=UTF-8` |
| `Checksum` | §2.2.2.2 | Response | GET module/config | `"ef52442708671f7af8dc5a1fc444a601fa25d8290d6b91cda945427b26e07a15"` |
| `ChecksumAlgorithm` | §2.2.2.3 | Response | checksum algorithm | `"SHA-256"` |
| `ConfigurationName` | §2.2.2.4 | Request | GET configuration | `"SubPart1"` |
| `ProtocolVersion` | §2.2.2.5 | Request+response | protocol version | `"2.0"` |
| `AgentId` | §2.2.2.6 | Request | node identity | `"34C8104D-F7BA-4672-8226-0809B0A3BEC3"` |
| `Authorization` | §2.2.2.7 | Request | `Shared` authentication | `"Shared GKtPgocze1AM/pgc3LQzyGpDCRs15KoKx/2eXxlL8+w="` |
| `DSC-certificateRotation` | §2.2.2.8 | Response | solicit rotation | `"True"` |

### 2.2.2.1 Content-Type

```
Content-Type  = "Content-Type: " "application/octet-stream" CRLF /
                "Content-Type: " "application/json" [";charset=UTF-8"] CRLF
```

- `application/octet-stream`: defined for a **request** to the server and a **GET
  response** (module or configuration).
- `application/json`: defined for a **request** to the server and a **POST
  response**.

### 2.2.2.2 Checksum

```
Checksum = "Checksum:" Check-SumValue CRLF
Check-SumValue = DQUOTE Check-basevalue DQUOTE / DQUOTE DQUOTE
Check-basevalue = BASE16 ; [RFC4648]
```

- **base16** (hexadecimal) value of the hash of the response body.
- An empty string (`""`) is allowed.

### 2.2.2.3 ChecksumAlgorithm

```
ChecksumAlgorithm = "ChecksumAlgorithm:" DQUOTE Check-sumAlgorithmvalue DQUOTE CRLF
Check-sumAlgorithmvalue = "SHA-256" ; [RFC4634]
```

### 2.2.2.4 ConfigurationName

```
ConfigurationName = "ConfigurationName:" DQUOTE Configuration-Namevalue DQUOTE CRLF
Configuration-Namevalue = Element *(Element)
Element = DIGIT / ALPHA
```

### 2.2.2.5 ProtocolVersion

```
ProtocolVersion = "ProtocolVersion:" DQUOTE ProtocolVersion-Namevalue DQUOTE CRLF
ProtocolVersion-Namevalue = Element *(Element)
Element = DIGIT
```

Current value **hardcoded**: `"2.0"`.

### 2.2.2.6 AgentId

```
AgentId = "AgentId:" DQUOTE AgentId-Namevalue DQUOTE CRLF
AgentId-Namevalue ":" Element *(Element)
Element = DIGIT / ALPHA / "-"
```

The `AgentId` header is a **unique GUID** generated once and stored in the
Registry. Spec example: `"34C8104D-F7BA-4672-8226-0809B0A3BEC3"` (unbraced form).

### 2.2.2.7 Authorization

```
Authorization = "Authorization:" Shared DQUOTE Authorization-Namevalue DQUOTE CRLF
Authorization-Namevalue = A signature generated from an HMAC hash of the request body
Element = DIGIT / ALPHA / "-" / "+"
```

The `Shared` authorization key is generated **during registration** and serves to
verify the payload sent to the server.

### 2.2.2.8 DSC-certificateRotation

```
DSC-certificateRotation = "DSC-certificateRotation:" DQUOTE DSC-certificateRotation-Namevalue DQUOTE CRLF
DSC-certificateRotation-Namevalue = "True"
```

The server **MAY** send this response header for every message except
`CertificateRotation` (§3.12) and `RegisterDscAgent` (§3.9). The only allowed value
is `True`; all others are reserved. `True` indicates that the client **SHOULD**
attempt the `CertificateRotation` message.

---

## 2.2.3 Common URI parameters (§2.2.3)

Summary table of the URI parameters defined by the protocol:

| Parameter | Section | Definition |
|---|---|---|
| `ConfigurationId` | §2.2.3.1 | UUID [RFC4122] §3 |
| `ModuleName` | §2.2.3.2 | string `DIGIT / ALPHA / "_"` |
| `ModuleVersion` | §2.2.3.3 | 2 to 4 groups of digits separated by `.`, or empty |
| `AgentId` | §2.2.3.4 | unique GUID [RFC4122], **braced** form in the URI |

### 2.2.3.1 ConfigurationId

`ConfigurationId` is a **UUID** ([RFC4122] §3).

### 2.2.3.2 ModuleName

```
MODULENAME = Element *(Element)
Element = DIGIT / ALPHA / "_"
```

### 2.2.3.3 ModuleVersion

```
MODULEVERSION = SQUOTE MULTIDIGIT "." MULTIDIGIT SQUOTE
              / SQUOTE MULTIDIGIT "." MULTIDIGIT "." MULTIDIGIT SQUOTE
              / SQUOTE MULTIDIGIT "." MULTIDIGIT "." MULTIDIGIT "." MULTIDIGIT SQUOTE
              / SQUOTE SQUOTE (NULL character)
MULTIDIGIT = DIGIT *[DIGIT]
```

May be an empty string or **two to four groups of digits** separated by a period.

### 2.2.3.4 AgentId

```
AgentId: "AgentId" : DQUOTE AgentId-Namevalue DQUOTE CRLF
AgentId-Namevalue: Element . *(Element)
Element: DIGIT / ALPHA
```

It is a **unique GUID** generated once and stored in the Registry. Spec example
(**braced** form, used in the URI):
`"{34C8104D-F7BA-4672-8226-0809B0A3BEC3}"`.

> ⚠️ **GUID forms.** The header (§2.2.2.6) and the URI parameter (§2.2.3.4)
> render the same GUID in two forms: **unbraced** in the header, **braced** in the
> URI. Any format validator must accept all four variants: canonical dashed,
> braced dashed, and 32-hex no-dash. We rely on `isValidGUID` (soft validation,
> v1.16).

---

## Checksum algorithm (server-side MUST rules)

For `GetConfiguration` and `GetModule`, the server **MUST** send `Checksum` and
`ChecksumAlgorithm` in the response headers, then generate the checksum:

1. compute the hash of the **response body** with the `ChecksumAlgorithm`
   algorithm ([RFC4634] §4.1);
2. base16-encode the hash ([RFC4648] §8).

---
*Referenced sections: §1.7, §2.1, §2.2.2, §2.2.3.*
