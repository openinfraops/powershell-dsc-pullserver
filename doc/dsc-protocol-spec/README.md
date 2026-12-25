# MS-DSCPM Specification — per-operation reference

This directory contains a **reference mapping** of the
**Microsoft Desired State Configuration Pull Model Protocol ([MS-DSCPM])**
(rev. 10.0, 2024-04-23), split **one file per operation**. The goal is to have a
single authoritative source, aligned with the official spec, for:
- verifying that the server (`go-dsc-pull`) is **aligned** with what a real LCM v2
  (Windows DSC) expects;
- serving as the basis for conformance checks and future interoperability tests.

> **Source.** The reference spec is the official **MS-DSCPM** document
> (rev. 10.0, 2024-04-23). The section references (`§x.y`) below refer to that
> revision. The spec is published by Microsoft and can be downloaded free of
> charge; we do not bundle a copy in the repository because its redistribution
> terms were not verified. A short summary of the protocol is kept at
> <https://learn.microsoft.com/openspecs/windows_protocols/ms-dscpm/> — see the
> [Protocol overview](#protocol-overview) below.

---

## Contents

| Document | Operation | MS-DSCPM section | Version | Server status |
|---|---|---|---|---|
| [registerdscagent.md](registerdscagent.md) | **RegisterDscAgent** | §3.9 | 2 | ✅ |
| [getdscaction.md](getdscaction.md) | **GetDscAction** | §3.8 | 2.0 | ✅ |
| [getconfiguration.md](getconfiguration.md) | **GetConfiguration** | §3.6 (2.0) · §3.1 (1.0/1.1) | 2.0 / 1.x | ✅ / ⚠️ |
| [getmodule.md](getmodule.md) | **GetModule** | §3.7 (2.0) · §3.2 (1.0/1.1) | 2.0 / 1.x | ✅ / ❌ |
| [sendreport.md](sendreport.md) | **SendReport** | §3.10 | 2.0 | ✅ |
| [getreports.md](getreports.md) | **GetReports** | §3.11 | 2.0 | ✅ |
| [certificaterotation.md](certificaterotation.md) | **CertificateRotation** | §3.12 | 2 | ✅ |
| [getaction.md](getaction.md) | **GetAction** | §3.3 | 1.0/1.1 | ❌ |
| [sendstatusreport.md](sendstatusreport.md) | **SendStatusReport** | §3.4 | 1.0/1.1 | ❌ |
| [getstatusreport.md](getstatusreport.md) | **GetStatusReport** | §3.5 | 1.0/1.1 | ❌ |
| [json-schema.md](json-schema.md) | **Appendix A — Full JSON Schema** | §6 | — | — |
| [product-behavior.md](product-behavior.md) | **Appendix B — Product Behavior** | §7 | — | — |
| [_common.md](_common.md) | **Transport, HTTP headers, URI parameters** | §2.1–§2.2 | — | — |
| [sequences.md](sequences.md) | **Sequences / examples** | §3/§4 | — | — |

> The support matrix (✅/⚠️/❌) is taken from
> [`../dscpull/protocol-implementation.md`](../dscpull/protocol-implementation.md).
> Legend: ✅ implemented · ⚠️ partially implemented (or documented deviation) ·
> ❌ not implemented.

---

## Protocol overview

The **MS-DSCPM** protocol transports, over **HTTP 1.1** ([RFC2616]), the exchanges
between a **DSC node (LCM)** and a **pull server**. It is used to:
- **register** a client (`RegisterDscAgent`);
- **retrieve** the node's configuration (`GetConfiguration`) and **modules**
  (`GetModule`);
- ask the server for the **action** to take (`GetDscAction`);
- **report** status (`SendReport`) and **re-read** its own reports (`GetReports`);
- **rotate** the client certificate (`CertificateRotation`).

All operations are **versioned**. This server implements the **Version 2.0** wire
format for the operations it supports (see the matrix above).

### Cross-cutting principles

- **Version / capability negotiation:** **none** (spec §1.7 « Versioning and
  Capability Negotiation » = `None`). Versioning is carried solely by the
  `ProtocolVersion` header, whose value is hardcoded to `2.0` (§2.2.2.5). The
  server therefore always answers in the v2.0 format.
- **Transport:** HTTP 1.1. No TCP port is reserved; port **80** is commonly used.
  The protocol uses HTTP access authentication ([RFC2616] §11).
- **Content-Type (two families):**
  - `application/octet-stream` — GET configuration / module (BLOB response body);
  - `application/json` (`;charset=UTF-8` optional) — POST and POST responses, GET
    reports.
- **Node identity:** the `AgentId` (or `ConfigurationId` in v1.x) is a **UUID**
  [RFC4122]. It appears in the **URL path** and/or the `AgentId` **header**.

---

## Operation file format

Each operation file follows the same skeleton:

1. **Summary** — what the operation does, and what triggers it.
2. **Resource (URI)** — the « point » (`Action`, `Node(s)`, `Modules`…) and the
   allowed HTTP verb.
3. **Request structure (ABNF)** — the exact grammar from the spec.
4. **Request / response headers** — required (REQ) and optional (OPT).
5. **Status codes** — `200`, `400`, `401`, `404`, `409`…
6. **Request / response body** — packet fields + JSON schema (see
   [json-schema.md](json-schema.md)).
7. **Processing rules** — server- and client-side MUST/SHOULD rules.
8. **Implementation notes** — alignment with `go-dsc-pull` and any deviations.

---
*Generated from the 2024-04-23 revision of the spec. Alignment errors should be
reported and fixed here rather than in code constants.*
