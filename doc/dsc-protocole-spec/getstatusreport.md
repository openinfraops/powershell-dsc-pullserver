# GetStatusReport — §3.5 (Versions 1.0/1.1)

> **Objet.** Le client relit ses rapports de statut. C'est l'équivalent **legacy** de
> `GetReports` (v2.0, §3.11). **Non implémenté par `go-dsc-pull`.**

## 1. Résumé

- **Verbe HTTP :** `GET`.
- **Ressource :** `Node(ConfigurationId={ConfigurationId})/StatusReports`.
- **Content-Type :** `application/json`.
- **Schéma :** aucune information dans le corps de la requête ; la réponse est un
  **BLOB** (`StatusReportContent`).
- `ConfigurationID = UUID ; [RFC4122]`.

## 2. Ressource (URI)

```
Node(ConfigurationId={ConfigurationId})/StatusReports
```

- Verbe autorisé : `GET`.

### Codes de statut (ressource)

| Status code | Reason phrase | Description |
|---|---|---|
| 200 | OK | Returned when the request is completed. |
| 400 | BAD REQUEST | The request could not be understood by the server due to malformed syntax. |
| 404 | NOT FOUND | Returned when the resource is not found. |

## 3. Syntaxe (ABNF)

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

Réponse :

```
DSC-GetStatusReport-Response  = Status-Line DSC-GetStatusReportResp-Headers DSC-GetStatusReportResp-Body
DSC-GetStatusReportResp-Header-REQ  = Content-Length / Content-Type
DSC-GetStatusReportResp-Header-OPT  = Server
DSC-GetStatusReportResp-Body = StatusReportContent ; §3.5.5.1.1.2
```

### Codes de statut (réponse)

| Status code | Description |
|---|---|
| 200 | Request completed. |
| 400 | Bad request. |
| 404 | The resource is not found. |

## 4. Corps de requête

**Aucune information** transférée dans le corps de la requête.

## 5. Corps de réponse — `StatusReportContent`

`StatusReportContent` représente un **BLOB** (les rapports de statut du nœud).

## 6. Règles de traitement (§3.5.5.1.1.3)

Le client envoie `GetStatusReport` avec `content-type: application/json` et un corps
de §3.5.5.1.1.1. Le serveur répond avec les codes de statut de §3.5.5.1.1.

- **Timers / Initialization / Higher-Layer Triggered Events / Timer Events / Other
  Local Events : `None.`**

## 7. Notes de mise en œuvre (`go-dsc-pull`)

**❌ Non implémenté.** Le LCM doit utiliser `GetReports` (v2.0, §3.11). Voir
[`../dscpull/protocol-implementation.md`](../dscpull/protocol-implementation.md).
