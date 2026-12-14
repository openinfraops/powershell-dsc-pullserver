# Sequences / examples (§3 & §4)

The spec documents **sequences** for each operation — the ordered set of exchanges
between the client (LCM) and the server. In the source (DOCX), these examples are
rendered as sequence motifs (lines/messages); here is their analysis as logical
steps.

> ⚠️ Sequences are **exchange motifs** (the text output of the DOCX does not
> reproduce the drawing). This file synthesizes the expected flow; for the **exact
> message wiring** (URI, headers, body, status codes) refer to the corresponding
> operation file.

---

## Sequence: RegisterDscAgent (§3.9)

1. The client LCM builds its **AgentId** (UUID) and its certificate.
2. `PUT /PSDSCPullServer.svc/Nodes(AgentId='<agentId>')` with `Content-Type:
   application/json` and `Authorization: Shared <hmac>`.
3. The server **verifies** the authorization (HMAC of the body, §2.2.2.7),
   **registers** the node (AgentId → certificate + metadata) and answers `200 OK`.
4. The client is ready for the following pulls.

## Sequence: GetDscAction (§3.8)

1. `POST /PSDSCPullServer.svc/Nodes(AgentId='<agentId>')/GetDscAction` with
   `Content-Type: application/json`.
2. Body `ActionRequest` (optional `ClientStatus`).
3. The server answers `ActionContent` (`NodeStatus` = `GetConfiguration`/
   `UpdateMetaConfiguration`/`Retry`/`OK`, with `Details[]`).
4. Depending on `NodeStatus`, the client downloads the configuration or updates the
   meta-configuration.

## Sequence: GetConfiguration (§3.6 / §3.1)

1. `GET /PSDSCPullServer.svc/Nodes(AgentId='<agentId>')/Configurations(ConfigurationName='<config>')/ConfigurationContent`
   (`application/octet-stream`).
2. The server checks the `AgentId` + `ConfigurationName` (case-insensitive).
3. Response `200` with `Checksum` + `ChecksumAlgorithm` + `ProtocolVersion: 2.0`, and
   the **BLOB body** (MOF).
4. The client applies the configuration.

## Sequence: GetModule (§3.7 / §3.2)

1. `GET /PSDSCPullServer.svc/Modules(ModuleName='<module>',ModuleVersion='<version>')/ModuleContent`
   (`application/octet-stream`).
2. The server matches `ModuleName`/`ModuleVersion` (case-insensitive).
3. Response `200` with `Checksum` + `ChecksumAlgorithm` + `AgentId` +
   `ProtocolVersion: 2.0`, and the **module BLOB body**.

> **Implementation note:** this server does **not** emit the `AgentId` response
> header on GetModule (the module resource carries no `agentId`); see
> [getmodule.md](getmodule.md).

## Sequence: SendReport (§3.10)

1. `POST /PSDSCPullServer.svc/Nodes(AgentId='<agentId>')/SendReport` with
   `Content-Type: application/json`.
2. Body `ReportRequest` (with mandatory `JobId`).
3. The server stores the report (returned by `GetReports`) and answers `200 OK`.

## Sequence: GetReports (§3.11)

1. `GET /PSDSCPullServer.svc/Nodes(AgentId='<agentId>')/Reports(JobId='<jobId>')`.
2. The server returns the **stored raw report** (`ReportContent` BLOB).

## Sequence: SendStatusReport / GetStatusReport (§3.4 / §3.5, v1.x)

**Legacy** variants, replaced by `SendReport`/`GetReports` in v2.0. Not implemented
by `go-dsc-pull`.

---

## Note on version negotiation

As there is **no** capability negotiation (§1.7 = `None`), the sequence does not
include a version exchange: the client announces `ProtocolVersion: 2.0` and the
server answers in v2.0.
