# GetStatusReport — §3.5 (Versions 1.0/1.1)

> **Purpose.** The client re-reads its status reports. It is the **legacy**
> equivalent of `GetReports` (v2.0, §3.11). **Not implemented by `go-dsc-pull`.**

## 1. Summary

- **HTTP verb:** `GET`.
- **Resource:** `Node(ConfigurationId={ConfigurationId})/StatusReports`.
- **Content-Type:** `application/json`.
- **Schema:** no information in the request body; the response is a **BLOB**
  (`StatusReportContent`).
- `ConfigurationID = UUID ; [RFC4122]`.

## 2. Resource (URI)

```
Node(ConfigurationId={ConfigurationId})/StatusReports
```

- Allowed verb: `GET`.

### Resource status codes

| Status code | Reason phrase | Description |
|---|---|---|
| 200 | OK | Returned when the request is completed. |
| 400 | BAD REQUEST | The request could not be understood by the server due to malformed syntax. |
| 404 | NOT FOUND | Returned when the resource is not found. |

## 3. Syntax (ABNF)

```
DSC-GetStatusReport-Request  =  DSC-GetStatusReport-Req-Line DSC-GetStatusReportSetReq-Headers
DSC-GetStatusReport-Req-Line   = "GET" SP Request-URI SP HTTP-Version CRLF
DSC-GetStatusReportRequest-URI-End = "Node(ConfigurationId=" SQUOTE ConfigurationID SQUOTE RBRACKET FSLASH "StatusReports"
SQUOTE = %x27 ; '
RBRACKET = %x29 ; )
FSLASH = %x2F ; /
ConfigurationID = UUID ; [RFC4122]

DSC-GetStatusReportSetReq-Header-REQ    = Host / Accept / ContentType / Content-Length
DSC-GetStatusReportSetReq-Header-OPT    = Connection / Expect
```

Response:

```
DSC-GetStatusReport-Response  = Status-Line DSC-GetStatusReportResp-Headers DSC-GetStatusReportResp-Body
DSC-GetStatusReportResp-Header-REQ  = Content-Length / Content-Type
DSC-GetStatusReportResp-Header-OPT  = Server
DSC-GetStatusReportResp-Body = StatusReportContent ; §3.5.5.1.1.2
```

### Response status codes

| Status code | Description |
|---|---|
| 200 | Request completed. |
| 400 | Bad request. |
| 404 | The resource is not found. |

## 4. Request body

**No information** is transferred in the request body.

## 5. Response body — `StatusReportContent`

`StatusReportContent` represents a **BLOB** (the node's status reports).

## 6. Processing rules (§3.5.5.1.1.3)

The client sends `GetStatusReport` with `content-type: application/json` and a body
of §3.5.5.1.1.1. The server responds with the status codes of §3.5.5.1.1.

- **Timers / Initialization / Higher-Layer Triggered Events / Timer Events / Other
  Local Events: `None.`**

## 7. Implementation notes (`go-dsc-pull`)

**❌ Not implemented.** The LCM must use `GetReports` (v2.0, §3.11). See
[`../dscpull/protocol-implementation.md`](../dscpull/protocol-implementation.md).
