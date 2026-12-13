# GetAction — §3.3 (Versions 1.0/1.1)

> **Purpose.** The client asks the server for the **action** to perform (get the
> configuration, retry, or OK). It is the **legacy** equivalent of `GetDscAction`
> (v2.0, §3.8). **Not implemented by `go-dsc-pull`.**

## 1. Summary

- **HTTP verb:** `POST`.
- **Resource:** `Action(ConfigurationId={ConfigurationId})/GetAction`.
- **Content-Type:** `application/json`.
- **Schema:** `ActionRequest` (request) → `ActionContent` (response).
- `CONFIGURATIONID = UUID ; [RFC4122]`.

## 2. Resource (URI)

```
Action(ConfigurationId={ConfigurationId})/GetAction
```

- Allowed verb: `POST` — « POSTs the data to the server and gets action from the
  server. »

### Resource status codes

| Status code | Reason phrase | Description |
|---|---|---|
| 200 | OK | The Request completed. |
| 400 | BAD REQUEST | The request could not be understood by the server due to malformed syntax. |
| 404 | NOT FOUND | The resource is not found. |

## 3. Syntax (ABNF)

```
DSC-GetAction-Request  =  DSC-GetAction-Req-Line DSC-GetActionSetReq-Headers DSC-GetActionReq-Body
DSC-GetAction-Req-Line   = "POST" SP Request-URI SP HTTP-Version CRLF
DSC-GetActionRequest-URI-End = "Action(ConfigurationId=" SQUOTE CONFIGURATIONID SQUOTE RBRACKET FSLASH "GetAction"
CONFIGURATIONID = UUID ; [RFC4122]

DSC-GetActionSetReq-Header-REQ    = Host / Accept / ContentType / Content-Length
DSC-GetActionSetReq-Header-OPT    = Connection / Expect
DSC-GetActionReq-Body = ActionRequest ; §3.3.5.1.1.1
```

Response:

```
DSC-GetAction-Response  = Status-Line DSC-GetActionResp-Headers DSC-GetActionResp-Body
DSC-GetActionResp-Header-REQ  = Content-Length / Content-Type
DSC-GetActionResp-Header-OPT  = Server
DSC-GetActionResp-Body = ActionContent ; §3.3.5.1.1.2
```

### Response status codes

| Status code | Description |
|---|---|
| 200 | Request completed. |
| 400 | Bad request. |
| 404 | The resource is not found. |

## 4. Request body — `ActionRequest`

| Field | Description |
|---|---|
| **Checksum** | Checksum (§2.2.2.2). **MUST** be included. |
| **ChecksumAlgorithm** | Algorithm (§2.2.2.3). **MUST** be included. |
| **NodeCompliant** | `TRUE` or `FALSE`. |
| **StatusCode** | Number between –2147483648 and 2147483647. **SHOULD** be included. |
| **ConfigurationName** | Opaque name (§2.2.2.4). |

## 5. Response body — `ActionContent`

| Field | Description |
|---|---|
| **Value** | `MUST` be `GetConfiguration`, `Retry` (product behavior `<7>`) or `OK`. |

## 6. Implementation notes (`go-dsc-pull`)

**❌ Not implemented.** The LCM must use `GetDscAction` (v2.0, §3.8). See
[`../dscpull/protocol-implementation.md`](../dscpull/protocol-implementation.md).
