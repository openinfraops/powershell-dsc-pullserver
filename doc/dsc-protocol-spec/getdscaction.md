# GetDscAction — §3.8 (Version 2.0)

> **Purpose.** The client asks the server for the **action** to perform (get the
> configuration, update the meta-configuration, retry, or OK). This is the operation
> the LCM calls at each pull cycle **before** downloading the configuration.

## 1. Summary

- **HTTP verb:** `POST`.
- **Resource:** `Nodes(AgentId={AgentId})/GetDscAction`.
- **Content-Type:** `application/json`.
- **Schema:** `ActionRequest` (request) → `ActionContent` (response).
- The client may include `ClientStatus` in the request body.

## 2. Resource (URI)

```
Nodes(AgentId={AgentId})/GetDscAction
```

- Description: « Get the action from the server. »
- Allowed verb: `POST` — « POSTs the data to the server and gets action from the
  server. »
- `AGENTID = UUID ; as specified in [RFC4122]`.

### Resource status codes

| Status code | Reason phrase | Description |
|---|---|---|
| 200 | OK | The request completed. |
| 400 | BAD REQUEST | The request could not be understood by the server due to malformed syntax. |
| 401 | UNAUTHORIZED | The client is not authorized to send the request. |
| 404 | NOT FOUND | The resource is not found. |

## 3. Syntax (ABNF)

```
DSC-GetDscAction-Request  =  DSC-GetDscAction-Req-Line DSC-GetDscActionSetReq-Headers DSC-GetDscActionReq-Body
DSC-GetDscAction-Req-Line   = "POST" SP Request-URI SP HTTP-Version CRLF
DSC-GetDscActionRequest-URI-End = "Nodes(AgentId=" SQUOTE AGENTID SQUOTE RBRACKET FSLASH "GetDscAction"
SQUOTE = %x27 ; '
RBRACKET = %x29 ; )
FSLASH = %x2F ; /
AGENTID = UUID ; [RFC4122]

DSC-GetDscActionSetReq-Header-REQ    = Host / Accept / ContentType / Content-Length
DSC-GetDscActionSetReq-Header-OPT    = Connection / Expect
DSC-GetDscActionReq-Body = ActionRequest ; §3.8.5.1.1.1
```

Response:

```
DSC-GetDscAction-Response  = Status-Line DSC-GetDscActionResp-Headers DSC-GetDscActionResp-Body
DSC-GetDscActionResp-Header-REQ  = Content-Length / Content-Type
DSC-GetDscActionResp-Header-OPT  = Server
DSC-GetDscActionResp-Body = ActionContent ; §3.8.5.1.1.2
```

### Response status codes

| Status code | Description |
|---|---|
| 200 | Request completed. |
| 400 | Bad request. |
| 401 | Unauthorized. |
| 404 | The resource is not found. |

## 4. Headers

- **Request:** `Host`, `Accept`, `Content-Type`, `Content-Length` (REQ);
  `Connection`, `Expect` (OPT).
- **Response:** `Content-Length`, `Content-Type` (REQ); `Server` (OPT).

## 5. Request body — `ActionRequest`

| Field | Description |
|---|---|
| **ClientStatus** | Array (`array`, `minItems:1`, `uniqueItems`) of the following elements: |
| ↳ `Checksum` | checksum (§2.2.2.2) |
| ↳ `ChecksumAlgorithm` | algorithm (§2.2.2.3), `SHA-256` |
| ↳ `ConfigurationName` | opaque name (§2.2.2.4) |

## 6. Response body — `ActionContent`

| Field | Description |
|---|---|
| **NodeStatus** | `MUST` be `GetConfiguration`, `UpdateMetaConfiguration`, `Retry` or `OK`. |
| **Details** | Array (`required: false`) of: |
| ↳ `ConfigurationName` | opaque name (§2.2.2.4) |
| ↳ `Status` | `MUST` be `GetConfiguration`, `UpdateMetaConfiguration`, `Retry` or `OK` |

### JSON schema (Appendix A)

```json
{
  "title": "GetDscAction request schema (AgentID)",
  "type": "object",
  "properties": {
    "ClientStatus": { "type": "array", "minItems": 1, "uniqueItems": true,
      "items": [ { "type": "object",
        "properties": {
          "Checksum": { "type": [ "string", "null" ] },
          "ConfigurationName": { "type": [ "string", "null" ] },
          "ChecksumAlgorithm": { "enum": [ "SHA-256" ] } } } ] } } }
}
```

```json
{
  "title": "GetDscAction response",
  "type": "object",
  "properties": {
    "NodeStatus": { "enum": [ "OK", "RETRY", "GetConfiguration", "UpdateMetaConfiguration" ] },
    "Details": { "type": "array", "required": false,
      "items": [ { "type": "object", "required": true,
        "properties": {
          "ConfigurationName": { "type": "string", "required": true },
          "Status": { "enum": [ "OK", "RETRY", "GetConfiguration", "UpdateMetaConfiguration" ] } } } ] } } }
}
```

## 7. Processing rules (§3.8.5.1.1.3)

The client sends `GetDscAction` with `content-type: application/json` and a body of
§3.8.5.1.1.1. The client **MAY** include `ClientStatus` in the body. The server
responds with `content-type: application/json` and the body of §3.8.5.1.1.2.

- **Abstract Data Model / Timers / Initialization / Higher-Layer Triggered Events /
  Timer Events / Other Local Events: `None.`**

## 8. Implementation notes (`go-dsc-pull`)

- The server implements `POST /PSDSCPullServer.svc/{id}/GetDscAction`.
- The action decision (config vs. meta-config vs. recompile) is driven by the node
  state (`needs_recompile`, `force_cert_rotation`, `ConfigurationName` coherence).
- This endpoint also receives the `DSC-certificateRotation` header (renewal) when
  applicable.
