# Appendix B — Product Behavior (§7)

**Product behavior** notes of the MS-DSCPM spec (2024-04-23 revision). They state the
**availability** of a feature depending on the **client (LCM)** operating system.
Useful to know what a given LCM is capable of emitting.

> ⚠️ These are **client (LCM) limitations**, not server ones. A v2.0 server can serve
> v2.0 regardless of whether the LCM supports it.

| Note | Affected section | Feature not available on |
|---|---|---|
| `<1>` | §2.2.2.4 | `ConfigurationName` — Windows 7, Server 2008 R2, Server 2012, Windows 8.1, Server 2012 R2 |
| `<2>` | §2.2.2.5 | `ProtocolVersion` — Windows 7, Server 2008 R2, Server 2012, Windows 8.1, Server 2012 R2, Windows 10 v1507 |
| `<3>` | §2.2.2.6 | `AgentId` (header) — Windows 7, Server 2008 R2, Server 2012, Windows 8.1, Server 2012 R2, Windows 10 v1507 |
| `<4>` | §2.2.2.7 | `Authorization` — Windows 7, Server 2008 R2, Server 2012, Windows 8.1, Server 2012 R2, Windows 10 v1507 |
| `<5>` | §2.2.2.8 | `DSC-certificateRotation` — Windows 7, Server 2008 R2, Server 2012, Windows 8.1, Server 2012 R2, Windows 10 |
| `<6>` | §2.2.3.4 | `AgentId` (URI parameter) — Windows 7, Server 2008 R2, Server 2012, Windows 8.1, Server 2012 R2 |
| `<7>` | §3.3.5.1.1.2 | `Retry` (GetAction) — Windows 7, Server 2008 R2, Server 2012, Windows 8.1, Server 2012 R2 |
| `<8>` | §3.4 | `SendStatusReport` — Windows 7, Server 2008 R2, Server 2012, Windows 8.1, Server 2012 R2 |
| `<9>` | §3.5 | `GetStatusReport` — Windows 7, Server 2008 R2, Server 2012, Windows 8.1, Server 2012 R2 |
| `<10>` | §3.6 | `GetConfiguration` v2.0 — Server 2008 R2, Server 2012, Server 2012 R2 |
| `<11>` | §3.7 | `GetModule` v2.0 — Server 2008 R2, Server 2012, Server 2012 R2 |
| `<12>` | §3.8 | `GetDscAction` — Server 2008 R2, Server 2012, Server 2012 R2 |
| `<13>` | §3.9 | `RegisterDscAgent` — Server 2008 R2, Server 2012, Server 2012 R2 |
| `<14>` | §3.9.5.1.1.1 | `PublicKey` (value) — Windows 7, Server 2008 R2, Server 2012, Windows 8.1, Server 2012 R2, Windows 10 |
| `<15>` | §3.10 | `SendReport` — Server 2008 R2, Server 2012, Server 2012 R2 |
| `<16>` | §3.11 | `GetReports` — Server 2008 R2, Server 2012, Server 2012 R2 |
| `<17>` | §3.12 | `CertificateRotation` — Windows 7, Server 2008 R2, Server 2012, Windows 8.1, Server 2012 R2, Windows 10 |

---

## Latest revision: addition

- **Windows Server 2025** was added to the list of applicable products.

---

## Points of attention for `go-dsc-pull`

- `<5>` (§2.2.2.8) — `DSC-certificateRotation` is a server-side `MAY`: implemented,
  driven by the DB setting `certificate_rotation_enabled`.
- `<16>` (§3.11) — `GetReports`: not available on Server 2008 R2 / 2012 / 2012 R2
  (LCM limitation).
- `<17>` (§3.12) — `CertificateRotation`: not available on Windows 7 / Server
  2008 R2 / 2012 / 8.1 / 2012 R2 / Windows 10 (LCM limitation). On LCMs that support
  it, the LCM does **not** fabricate a new certificate on its own: it publishes the
  certificate it already holds. A real renewal is driven by the certificate life
  cycle on the node (auto-enrollment / GPO / manual install), and the
  **re-registration** `Set-DscLocalConfigurationManager -Path <LCMConfig>`
  completes the handshake.
