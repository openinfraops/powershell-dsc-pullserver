# RegisterDscAgent — §3.9 (Version 2)

> **Purpose.** Register a client (node/LCM) with the server. This is the
> « registration point » that binds an `AgentId` (UUID) to the certificate and the
> node metadata. **This is the operation affected by the soft/strict
> `AgentId`/`NodeName` validation, which depends on `registration_validation_mode`
> (strict on a fresh install, lax on an upgrade).**

## 1. Summary

- **HTTP verb:** `PUT` (`POST` is accepted by the server, see matrix).
- **Resource:** `Nodes(AgentId={AgentId})`.
- **Content-Type:** `application/json`.
- **Body schema:** `RegisterDscAgentRequest` (see [json-schema.md](json-schema.md)).
- The client registers itself; the server answers `200`/`400`/`404`.

## 2. Resource (URI)

```
Nodes(AgentId={AgentId})
```

- Description: « Register a client. »
- Allowed verb: `PUT` — « Sends the registration to the server. »
- `AgentID = UUID ; as specified in [RFC4122]`.

### Resource status codes

| Status Code | Reason Phrase | Description |
|---|---|---|
| 200 | OK | The request completed. |
| 400 | BAD REQUEST | The request could not be understood by the server due to malformed syntax. |
| 404 | NOT FOUND | The resource is not found. |

## 3. Syntax (ABNF)

```
DSC-RegisterDscAgent-Request  =  DSC-RegisterDscAgent-Req-Line DSC-RegisterDscAgentReq-Headers
DSC-RegisterDscAgent-Req-Line   = "PUT" SP Request-URI SP HTTP-Version CRLF
Request-URI = Request-URI-Start DSC-RegisterDscAgent-URI-End
DSC-RegisterDscAgent-URI-End = "Nodes(Agentid=" SQUOTE AgentID SQUOTE RBRACKET
SQUOTE = %x27  ; ' (Single Quote)
RBRACKET = %x29 ; ) (Closing Bracket)
FSLASH = %x2F ; / (Forward Slash)
AgentID = UUID ; as specified in [RFC4122]

DSC-RegisterDscAgentReq-Headers = *( DSC-RegisterDscAgentSetReq-Header-REQ
     / DSC-RegisterDscAgentSetReq-Header-OPT )

DSC-RegisterDscAgentSetReq-Header-REQ    = Host / Accept / ContentType / Content-Length
DSC-RegisterDscAgentSetReq-Header-OPT    = Connection / Expect

DSC-RegisterDscAgentReq-Body = RegisterDscAgentRequest ; §3.9.5.1.1.1
```

Response:

```
DSC-RegisterDscAgent-Response  = Status-Line DSC-RegisterDscAgentResp-Headers DSC-RegisterDscAgentResp-Body
DSC-RegisterDscAgentResp-Header-REQ  = Content-Length / Content-Type
DSC-RegisterDscAgentResp-Header-OPT  = Server
DSC-RegisterDscAgentResp-Body = RegisterDscAgentContent ; §3.9.5.1.1.2
```

### Response status codes

| Status code | Description |
|---|---|
| 200 | Request completed. |
| 400 | Bad request. |
| 404 | The resource is not found. |

## 4. Headers

| Header | Usage | Value |
|---|---|---|
| `Host` | REQ | §14.23 [RFC2616] |
| `Accept` | REQ | §14.1 [RFC2616] |
| `Content-Type` | REQ | §2.2.2.1.2 |
| `Content-Length` | REQ | §14.13 [RFC2616] |
| `Connection` | OPT | §14.10 [RFC2616] |
| `Expect` | OPT | §14.20 [RFC2616] |
| — response `Content-Length` | REQ | §14.13 [RFC2616] |
| — response `Content-Type` | REQ | §2.2.2.1.2 |
| — response `Server` | OPT | §14.38 [RFC2616] |

## 5. Request body — `RegisterDscAgentRequest`

The `RegisterDscAgentRequest` packet transfers the following fields:

| Field | Description |
|---|---|
| **NodeName** | Identifies the **client name**. **Nullable** (`["string","null"]`), not required. |
| **LCMVersion** | Identifies the report generator on the client. |
| **ConfigurationNames** | Set of configurations **targetable** for this client. |
| **IpAddress** | Client IP addresses, separated by `;`. |
| **AgentInformation** | Values describing the agent: `LCMVersion`, `NodeName`, `IpAddress`. |
| **RegistrationInformation** | `RegistrationMessageType` + `CertificateInformation`. |
| **CertificateInformation** | `FriendlyName`, `Issuer`, `NotAfter`, `NotBefore`, `Subject`, `PublicKey`, `Thumbprint`, `Version`. |
| **PublicKey** | Certificate public key: base64 of the public key **followed by `;` + OID** of the hash algorithm. |

### JSON schema (Appendix A)

Actual structure (from [json-schema.md](json-schema.md)):

```json
{
  "title": "RegisterDscAgent request",
  "type": "object",
  "properties": {
    "AgentInformation": {
      "type": "object",
      "properties": {
        "LCMVersion": { "type": [ "string", "null" ] },
        "NodeName":    { "type": [ "string", "null" ] },
        "IPAddress":   { "type": [ "string", "null" ] }
      }
    },
    "RegistrationInformation": {
      "type": "object",
      "properties": {
        "RegistrationMessageType": { "type": [ "string", "null" ] },
        "CertificateInformation": {
          "type": "object",
          "properties": {
            "FriendlyName": { "type": [ "string", "null" ] },
            "Issuer":       { "type": [ "string", "null" ] },
            "NotAfter":     { "type": [ "string", "null" ] },
            "NotBefore":    { "type": [ "string", "null" ] },
            "Subject":      { "type": [ "string", "null" ] },
            "PublicKey":    { "type": [ "string", "null" ] },
            "Thumbprint":   { "type": [ "string", "null" ] },
            "Version":      { "type": [ "integer", "null" ] }
          }
        }
      },
      "ConfigurationNames": { "type": [ "string", "null" ] }
    }
  }
}
```

> **Item-1 attention point.** `AgentInformation.NodeName` is declared
> `["string","null"]`: the schema does **not** require a node name. In addition, the
> `AgentId` in the URI must be a **UUID** (§3.9, `AgentID = UUID`). Validation of
> `AgentId` / `NodeName` is controlled by `registration_validation_mode`. A
> **fresh 2.0.0 installation uses `strict`**: an invalid value is rejected with
> HTTP 400. An **upgraded installation keeps `lax`**: the registration is
> accepted, but the node is marked unsafe and is never compiled until corrected.
> Switch to `strict` once the fleet is clean. See
> [`../dscpull/protocol-implementation.md`](../dscpull/protocol-implementation.md#message-headers).

## 6. Response body — `RegisterDscAgentContent`

`RegisterDscAgentContent` represents a **BLOB** (no imposed structure).

## 7. Processing rules (§3.9.5.1.1.3)

The client sends the `RegisterDscAgent` request with `content-type: application/json`
and a body defined in §3.9.5.1.1.1. The server responds with the status codes of
§3.9.5.1.1 (`200`, `400`, `404`).

- **Timers / Initialization / Higher-Layer Triggered Events / Timer Events / Other
  Local Events: `None.`**

## 8. Implementation notes (`go-dsc-pull`)

- The server accepts `PUT` and `POST` on `/PSDSCPullServer.svc/{node}`.
- `Authorization: Shared <hmac>` is validated (HMAC-SHA256 of the body with the
  registration key) — §2.2.2.7.
- The `AgentId` from the path is parsed and, when present, used for certificate
  binding.
- **v1.16:** `isValidGUID` (dashed/braced/32-hex forms) is called in
  `RegisterHandler`; a non-GUID `AgentId` or an empty `NodeName` produces an
  `agent.register_validation` audit entry **without** a security notification.
  Strict mode (reject `400`) is deferred to v1.17.
