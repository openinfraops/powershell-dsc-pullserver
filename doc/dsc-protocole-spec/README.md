# Spécification MS-DSCPM — référence par opération

Ce répertoire contient une **cartographie de référence** du protocole
**Microsoft Desired State Configuration Pull Model Protocol ([MS-DSCPM])**
(rev. 10.0, 2024-04-23), découpée **un fichier par opération**. L'objectif est de
disposer d'une source fiable, alignée sur le spec officiel, pour :
- vérifier que le serveur (`go-dsc-pull`) est **aligné** avec ce que le LCM v2
  (Windows DSC) attend réellement ;
- servir de base pour les contrôles de conformité et les futurs tests d'interop.

> **Source.** Le spec de référence est le DOCX officiel MS-DSCPM
> (`[MS-DSCPM]-240423.docx`). Les références de sections (`§x.y`) ci-dessous se
> rapportent à cette révision. L'extraction texte brute de travail est conservée
> dans `C:\Users\cgerardl\AppData\Local\Temp\opencode\msdscpm_clean.txt`.

---

## Sommaire

| Document | Opération | Section MS-DSCPM | Version | Statut serveur |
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
| [_common.md](_common.md) | **Transport, en-têtes HTTP, paramètres d'URI** | §2.1–§2.2 | — | — |
| [sequences.md](sequences.md) | **Séquences / exemples** | §3/§4 | — | — |

> La matrice de support (✅/⚠️/❌) est reprise de
> [`../dscpull/protocol-implementation.md`](../dscpull/protocol-implementation.md).
> Légende : ✅ implémenté · ⚠️ partiellement implémenté (ou déviation documentée) ·
> ❌ non implémenté.

---

## Vue d'ensemble du protocole

Le protocole **MS-DSCPM** transporte, sur **HTTP 1.1** ([RFC2616]), les échanges
entre un **nœud DSC (LCM)** et un **serveur pull**. Il sert à :
- faire **enregistrer** un client (`RegisterDscAgent`) ;
- **récupérer** la configuration du nœud (`GetConfiguration`) et les **modules**
  (`GetModule`) ;
- demander au serveur l'**action** à effectuer (`GetDscAction`) ;
- **remonter** le statut (`SendReport`) et **relire** ses propres rapports
  (`GetReports`) ;
- **pivoter** le certificat client (`CertificateRotation`).

Toutes les opérations sont **versionnées**. Ce serveur implémente le format
**Version 2.0** pour les opérations qu'il supporte (voir la matrice ci-dessus).

### Principes transverses

- **Version / négociation de capacité :** **aucune** (spec §1.7 « Versioning and
  Capability Negotiation » = `None`). Le versionnage se fait uniquement par
  l'en-tête `ProtocolVersion`, dont la valeur est « codée en dur » à `2.0`
  (§2.2.2.5). Le serveur répond donc toujours au format v2.0.
- **Transport :** HTTP 1.1. Aucun port TCP n'est réservé ; le port **80** est
  communément utilisé. Le protocole utilise l'**authentification d'accès HTTP**
  ([RFC2616] §11).
- **Content-Type (deux familles) :**
  - `application/octet-stream` — GET configuration / module (réponse corps BLOB) ;
  - `application/json` (`;charset=UTF-8` optionnel) — POST et réponses POST, GET
    reports.
- **Identité du nœud :** l'`AgentId` (ou `ConfigurationId` en v1.x) est un **UUID**
  [RFC4122]. Il apparaît dans le **chemin d'URL** et/ou l'**en-tête** `AgentId`.

---

## Format d'un fichier d'opération

Chaque fichier d'opération suit le même squelette :

1. **Résumé** — ce que fait l'opération, et ce qui la déclenche.
2. **Ressource (URI)** — le « point » (`Action`, `Node(s)`, `Modules`…) et le
   verbe HTTP autorisé.
3. **Structure de la requête (ABNF)** — la grammaire exacte du spec.
4. **En-têtes de requête / de réponse** — requis (REQ) et optionnels (OPT).
5. **Codes de statut** — `200`, `400`, `401`, `404`, `409`…
6. **Corps de requête / de réponse** — champs du paquet (packet) + schéma JSON
   (renvoi vers [json-schema.md](json-schema.md)).
7. **Règles de traitement** — règles MUST/SHOULD côté serveur et côté client.
8. **Notes de mise en œuvre** — alignement avec `go-dsc-pull` et écarts éventuels.

---
*Généré à partir de la révision 2024-04-23 du spec. Les fautes d'alignement
doivent être signalées et corrigées ici plutôt que dans les constantes du code.*
