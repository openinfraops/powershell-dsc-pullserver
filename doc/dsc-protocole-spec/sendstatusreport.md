# SendStatusReport — §3.4 (Versions 1.0/1.1)

> **Purpose.** The client sends the server a **status report**. It is the **legacy**
> equivalent of `SendReport` (v2.0, §3.10). **Not implemented by `go-dsc-pull`.**

## 1. Summary

- **HTTP verb:** `POST`.
- **Resource:** `Node(ConfigurationID={ConfigurationId})/SendStatusReport` (the
  « Resource » table; the ABNF writes `Nodes(ConfigurationId=...)`).
- **Content-Type:** `application/json`.
- **Schema:** `StatusReportRequest` → empty response (`StatusReportContent`).
- `ConfigurationID = UUID ; [RFC4122]`.

## 2. Resource (URI)

```
Node(ConfigurationID={ConfigurationId})/SendStatusReport
```

- Allowed verb: `POST` — « Posts the data to the server and gets status from the
  server. »

### Resource status codes

| Status code | Reason phrase | Description |
|---|---|---|
| 200 | OK | The request completed. |
| 400 | BAD REQUEST | The server could not read the request due to malformed syntax. |
| 404 | NOT FOUND | The resource is not found. |

## 3. Syntax (ABNF)

```
DSC-SendStatusReport-Request  =  DSC-SendStatusReport-Req-Line DSC-SendStatusReportSetReq-Headers DSC-SendStatusReportReq-Body
DSC-SendStatusReport-Req-Line  = "POST" SP Request-URI SP HTTP-Version CRLF
DSC-SendStatusReportRequest-URI-End = "Nodes(ConfigurationId=" SQUOTE ConfigurationID SQUOTE RBRACKET FSLASH "SendStatusReport"
SQUOTE = %x27 ; '
RBRACKET = %x29 ; )
FSLASH = %x2F ; /
ConfigurationID = UUID ; [RFC4122]

DSC-SendStatusReportSetReq-Header-REQ    = Host / Accept / ContentType / Content-Length
DSC-SendStatusReportSetReq-Header-OPT    = Connection / Expect
DSC-SendStatusReportReq-Body = StatusReportRequest ; §3.4.5.1.1.1
```

Response:

```
DSC-SendStatusReport-Response  = Status-Line DSC-SendStatusReportResp-Headers DSC-SendStatusReportResp-Body
DSC-SendStatusReportResp-Header-REQ  = Content-Length / Content-Type
DSC-SendStatusReportResp-Header-OPT  = Server
DSC-SendStatusReportResp-Body = StatusReportContent ; §3.4.5.1.1.2
```

### Response status codes

| Status code | Description |
|---|---|
| 200 | Request completed. |
| 400 | Bad request. |
| 404 | The resource is not found. |

## 4. Request body — `StatusReportRequest`

| Field | Description |
|---|---|
| **JobId** | UUID [RFC4122] §3. **MUST** be included. |
| **NodeName** | Client name. |
| **OperationType** | Type of operation. |
| **LCMVersion** | Report generator (2 to 4 groups of digits separated by `.`). |
| **ReportFormatVersion** | Report identifier (2 to 4 groups of digits separated by `.`). |
| **ConfigurationVersion** | 2 to 4 groups of digits separated by `.`. |
| **IpAddress** | Client IP addresses separated by `;`. |
| **StartTime** | Start of the operation. |
| **EndTime** | End of the operation. |
| **Errors** | Errors of the operation. |
| **StatusData** | Status of the operation. |

## 5. Response body — `StatusReportContent`

**Contains no data** (empty packet).

## 6. Implementation notes (`go-dsc-pull`)

**❌ Not implemented.** The LCM must use `SendReport` (v2.0, §3.10). See
[`../dscpull/protocol-implementation.md`](../dscpull/protocol-implementation.md).
