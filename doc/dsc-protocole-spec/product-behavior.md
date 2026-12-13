# Appendix B — Product Behavior (§7)

Notes de **comportement produit** du spec MS-DSCPM (révision 2024-04-23). Elles
précisent la **disponibilité** d'une fonctionnalité selon le système d'exploitation
**client (LCM)**. Utile pour savoir ce qu'un LCM donné est capable d'émettre.

> ⚠️ Il s'agit de **limitations du client (LCM)**, pas du serveur. Un serveur v2.0
> peut servir v2.0 que le LCM le supporte ou non.

| Note | Section concernée | Fonctionnalité non disponible sur |
|---|---|---|
| `<1>` | §2.2.2.4 | `ConfigurationName` — Windows 7, Server 2008 R2, Server 2012, Windows 8.1, Server 2012 R2 |
| `<2>` | §2.2.2.5 | `ProtocolVersion` — Windows 7, Server 2008 R2, Server 2012, Windows 8.1, Server 2012 R2, Windows 10 v1507 |
| `<3>` | §2.2.2.6 | `AgentId` (en-tête) — Windows 7, Server 2008 R2, Server 2012, Windows 8.1, Server 2012 R2, Windows 10 v1507 |
| `<4>` | §2.2.2.7 | `Authorization` — Windows 7, Server 2008 R2, Server 2012, Windows 8.1, Server 2012 R2, Windows 10 v1507 |
| `<5>` | §2.2.2.8 | `DSC-certificateRotation` — Windows 7, Server 2008 R2, Server 2012, Windows 8.1, Server 2012 R2, Windows 10 |
| `<6>` | §2.2.3.4 | `AgentId` (paramètre URI) — Windows 7, Server 2008 R2, Server 2012, Windows 8.1, Server 2012 R2 |
| `<7>` | §3.3.5.1.1.2 | `Retry` (GetAction) — Windows 7, Server 2008 R2, Server 2012, Windows 8.1, Server 2012 R2 |
| `<8>` | §3.4 | `SendStatusReport` — Windows 7, Server 2008 R2, Server 2012, Windows 8.1, Server 2012 R2 |
| `<9>` | §3.5 | `GetStatusReport` — Windows 7, Server 2008 R2, Server 2012, Windows 8.1, Server 2012 R2 |
| `<10>` | §3.6 | `GetConfiguration` v2.0 — Server 2008 R2, Server 2012, Server 2012 R2 |
| `<11>` | §3.7 | `GetModule` v2.0 — Server 2008 R2, Server 2012, Server 2012 R2 |
| `<12>` | §3.8 | `GetDscAction` — Server 2008 R2, Server 2012, Server 2012 R2 |
| `<13>` | §3.9 | `RegisterDscAgent` — Server 2008 R2, Server 2012, Server 2012 R2 |
| `<14>` | §3.9.5.1.1.1 | `PublicKey` (valeur) — Windows 7, Server 2008 R2, Server 2012, Windows 8.1, Server 2012 R2, Windows 10 |
| `<15>` | §3.10 | `SendReport` — Server 2008 R2, Server 2012, Server 2012 R2 |
| `<16>` | §3.11 | `GetReports` — Server 2008 R2, Server 2012, Server 2012 R2 |
| `<17>` | §3.12 | `CertificateRotation` — Windows 7, Server 2008 R2, Server 2012, Windows 8.1, Server 2012 R2, Windows 10 |

---

## Dernière révision : ajout

- **Windows Server 2025** a été ajouté à la liste des produits applicables.

---

## Points de vigilance pour `go-dsc-pull`

- `<5>` (§2.2.2.8) — `DSC-certificateRotation` est un `MAY` côté serveur : implémenté,
  piloté par le réglage DB `certificate_rotation_enabled`.
- `<16>` (§3.11) — `GetReports` : non disponible sur Server 2008 R2 / 2012 / 2012 R2
  (limitation LCM).
- `<17>` (§3.12) — `CertificateRotation` : non disponible sur Windows 7 / Server
  2008 R2 / 2012 / 8.1 / 2012 R2 / Windows 10 (limitation LCM). Sur les LCM qui la
  supportent, le LCM **ne fabrique pas** un nouveau certificat seul : il publie le
  certificat qu'il possède déjà. Un vrai renouvellement est piloté par le cycle de
  vie du certificat sur le nœud (auto-enrôlement / GPO / installation manuelle),
  et la **re-registration** `Set-DscLocalConfigurationManager -Path <LCMConfig>`
  complète la poignée de main.
