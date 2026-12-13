# GetReports — §3.11 (Version 2.0)

> **Purpose.** The client re-reads a **status report** it previously sent via
> `SendReport`. It is the v2.0 equivalent of the old `GetStatusReport` (v1.x), but
> indexed by `JobId`.

## 1. Summary

- **HTTP verb:** `GET`.
- **Resource:** `Nodes(AgentId={AgentId})/Reports(JobId={JobId}))` (the « Resource »
  table carries a trailing `)`; the ABNF uses only one).
- **Content-Type:** `application/json`.
- **Schema:** no information in the request body; the response is a **BLOB**
  (`ReportContent`).
- `AgentID = UUID` and `JOBID = UUID` ([RFC4122]).

## 2. Resource (URI)

```
Nodes(AgentId={AgentId})/Reports(JobId={JobId}))
```

- Description: « Get the report from the server. »
- Allowed verb: `GET` — « Gets the report from the server. »

### Resource status codes

| Status code | Reason phrase | Description |
|---|---|---|
| 200 | OK | The request completed. |
| 400 | BAD REQUEST | The request could not be understood by the server due to malformed syntax. |
| 401 | NOT AUTHORIZED | The client is not authorized to send the request. |
| 404 | NOT FOUND | The resource is not found. |

## 3. Syntax (ABNF)

```
DSC-GetReports-Request  =  DSC-GetReports-Req-Line DSC-GetReportsSetReq-Headers
DSC-GetReports-Req-Line   = "GET" SP Request-URI SP HTTP-Version CRLF
DSC-GetReportsRequest-URI-End = "Nodes(AgentId=" SQUOTE AgentID SQUOTE RBRACKET FSLASH "Reports(JobId=" SQUOTE JOBID SQUOTE RBRACKET
SQUOTE = %x27 ; '
RBRACKET = %x29 ; )
FSLASH = %x2F ; /
AgentID = UUID ; [RFC4122]
JOBID = UUID ; [RFC4122]

DSC-GetReportsSetReq-Header-REQ    = Host / Accept / ContentType / Content-Length
DSC-GetReportsSetReq-Header-OPT    = Connection / Expect
```

Response:

```
DSC-GetReports-Response  = Status-Line DSC-GetReportsResp-Headers DSC-GetReportsResp-Body
DSC-GetReportsResp-Header-REQ  = Content-Length / Content-Type
DSC-GetReportsResp-Header-OPT  = Server
DSC-GetReportsResp-Body = ReportContent ; §3.11.5.1.1.2
```

### Response status codes

| Status code | Description |
|---|---|
| 200 | Request completed. |
| 400 | Bad request. |
| 401 | Not authorized. |
| 404 | The resource is not found. |

## 4. Headers

- **Request:** `Host`, `Accept`, `Content-Type`, `Content-Length` (REQ);
  `Connection`, `Expect` (OPT).
- **Response:** `Content-Length`, `Content-Type` (REQ); `Server` (OPT).

## 5. Request body

> « **There is no information transferred in the request body.** »

## 6. Response body — `ReportContent`

`ReportContent` represents a **BLOB** (the report, as the client sent it).

## 7. Processing rules (§3.11.5.1.1.3)

The client sends `GetReports` with `content-type: application/json` and a body of
§3.11.5.1.1.1. The server responds with the status codes of §3.11.5.1.1.2
(`200`, `400`, `401`, `404`).

- **Abstract Data Model / Timers / Initialization / Higher-Layer Triggered Events /
  Timer Events / Other Local Events: `None.`**

## 8. Implementation notes (`go-dsc-pull`)

- **Added in this release.** The server implements
  `GET /PSDSCPullServer.svc/Nodes(AgentId='<agentId>')/Reports(JobId='<jobId>')`.
- **Response:** the **full report JSON** as the client originally sent it (the
  server stores the raw body in `reports.raw_json`).
  `Content-Type: application/json`, `ProtocolVersion: 2.0`, `200 OK`.
- **Authentication:** the node is bound to the `agentId` in the path
  (`verifyNodeCertBinding`) — the presented certificate must match the stored
  thumbprint. Codes `400`, `401`, `403`, `404` as applicable.
- **Deviation vs spec:** §3.11.5.1.1.2 describes the response as `ReportContent` (a
  blob). This server returns the `raw_json` byte-for-byte, which is the
  `ReportContent` as the client sent it.
