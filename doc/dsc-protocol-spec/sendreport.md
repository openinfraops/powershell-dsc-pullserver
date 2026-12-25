# SendReport — §3.10 (Version 2.0)

> **Purpose.** The client sends the server a **status report** (the state of an
> operation: applied configuration, errors, reboot requested…). It is the v2.0
> equivalent of the old `SendStatusReport` (v1.x).

## 1. Summary

- **HTTP verb:** `POST`.
- **Resource:** `Nodes(AgentID={AgentId})/SendReport` (the « Resource » table writes
  `Nodes(AgentID=...)`; the ABNF writes `Node(AgentId=...)`).
- **Content-Type:** `application/json`.
- **Schema:** `ReportRequest` → empty response (`ReportContent`).
- The client **MUST** include `JobId` in the request body.

## 2. Resource (URI)

```
Nodes(AgentID={AgentId})/SendReport
```

- Description: « Send the status report to the server. »
- Allowed verb: `POST` — « Posts the data to the server and gets status from the
  server. »
- `AgentID = UUID; as specified in [RFC4122]`.

### Resource status codes

| Status code | Reason phrase | Description |
|---|---|---|
| 200 | OK | The request completed. |
| 400 | BAD REQUEST | The server could not read the request due to malformed syntax. |
| 401 | UNAUTHORIZED | The client is not authorized to send a report. |
| 404 | NOT FOUND | The resource is not found. |

## 3. Syntax (ABNF)

```
DSC-SendReport-Request  =  DSC-SendReport-Req-Line DSC-SendReportSetReq-Headers DSC-SendReportReq-Body
DSC-SendReport-Req-Line   = "POST" SP Request-URI SP HTTP-Version CRLF
DSC-SendReportRequest-URI-End = "Node(AgentId=" SQUOTE AgentID SQUOTE RBRACKET FSLASH "SendReport"
SQUOTE = %x27 ; '
RBRACKET = %x29 ; )
FSLASH = %x2F ; /
AgentID = UUID ; [RFC4122]

DSC-SendReportSetReq-Header-REQ    = Host / Accept / ContentType / Content-Length
DSC-SendReportSetReq-Header-OPT    = Connection / Expect
DSC-SendReportReq-Body = ReportRequest ; §3.10.5.1.1.1
```

Response:

```
DSC-SendReport-Response  = Status-Line DSC-SendReportResp-Headers DSC-SendReportResp-Body
DSC-SendReportResp-Header-REQ  = Content-Length / Content-Type
DSC-SendReportResp-Header-OPT  = Server
DSC-SendReportResp-Body = ReportContent ; §3.10.5.1.1.2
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

## 5. Request body — `ReportRequest`

| Field | Description | Type (schema) |
|---|---|---|
| **JobId** | UUID [RFC4122] §3. **REQUIRED** (`"required":"true"`). | `["string","null"]` |
| **OperationType** | Identifies the type of operation. | `["string","null"]` |
| **RefreshMode** | `Push` or `Pull`. | `enum ["Push","Pull"]` |
| **Status** | Status of the current operation. | `["string","null"]` |
| **LCMVersion** | Report generator on the client. | `["string","null"]` |
| **ReportFormatVersion** | Identifier of the report. | `["string","null"]` |
| **ConfigurationVersion** | 2 to 4 groups of digits separated by `.`. | `["string","null"]` |
| **NodeName** | Client name. | `["string","null"]` |
| **IpAddress** | Client IP addresses separated by `;`. | `["string","null"]` |
| **StartTime** | Start of the operation. | `["string","null"]` |
| **EndTime** | End of the operation. | `["string","null"]` |
| **RebootRequested** | `True` / `False`. | `enum ["True","False"]` |
| **Errors** | Errors of the operation. | `["string","null"]` |
| **StatusData** | Status of the operation. | `["string","null"]` |
| **AdditionalData** | Array of key/value pairs. | `array` (Key/Value, `required`) |

### JSON schema (Appendix A)

```json
{
  "title": "SendReport request schema",
  "type": "object",
  "properties": {
    "JobId": { "type": [ "string", "null" ], "required": "true" },
    "OperationType": { "type": [ "string", "null" ] },
    "RefreshMode": { "enum": [ "Push", "Pull" ] },
    "Status": { "type": [ "string", "null" ] },
    "LCMVersion": { "type": [ "string", "null" ] },
    "ReportFormatVersion": { "type": [ "string", "null" ] },
    "ConfigurationVersion": { "type": [ "string", "null" ] },
    "NodeName": { "type": [ "string", "null" ] },
    "IpAddress": { "type": [ "string", "null" ] },
    "StartTime": { "type": [ "string", "null" ] },
    "EndTime": { "type": [ "string", "null" ] },
    "RebootRequested": { "enum": [ "True", "False" ] },
    "Errors": { "type": [ "string", "null" ] },
    "StatusData": { "type": [ "string", "null" ] },
    "AdditionalData": { "type": "array", "required": false,
      "items": [ { "type": "object", "required": true,
        "properties": {
          "Key": { "type": "string", "required": true },
          "Value": { "type": "string", "required": true } } } ] } } }
}
```

## 6. Response body — `ReportContent`

`ReportContent` **contains no data** (empty packet).

## 7. Processing rules (§3.10.5.1.1.3)

The client sends `SendReport` with `content-type: application/json` and a body of
§3.10.5.1.1.1. The client **MUST** include `JobId`. The server responds with the
status codes of §3.10.5.1.1 (`200`, `400`, `401`, `404`).

- **Abstract Data Model / Timers / Initialization / Higher-Layer Triggered Events /
  Timer Events / Other Local Events: `None.`**

## 8. Implementation notes (`go-dsc-pull`)

- The server implements `POST /PSDSCPullServer.svc/{node}/SendReport`.
- The **raw body** (`raw_json`) is kept as-is so it can be returned by `GetReports`
  (the server returns the report byte-for-byte).
- The report feeds drift detection and the node's `has_error_last_report` status.
  `RebootRequested`/`SaveMode` drive recompilation.
- The client is **bound** to the `agentId` in the path (certificate binding
  verification), with the appropriate `400`/`401`/`403`/`404` codes.
