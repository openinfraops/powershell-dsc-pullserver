# GetReports — §3.11 (Version 2.0)

> **Objet.** Le client relit **un rapport de statut** qu'il a précédemment envoyé
> via `SendReport`. C'est l'équivalent v2.0 de l'ancien `GetStatusReport` (v1.x),
> mais indexé par `JobId`.

## 1. Résumé

- **Verbe HTTP :** `GET`.
- **Ressource :** `Nodes(AgentId={AgentId})/Reports(JobId={JobId}))` (le tableau
  « Resource » porte un `)` final ; l'ABNF n'en met qu'un).
- **Content-Type :** `application/json`.
- **Schéma :** aucune information dans le corps de la requête ; la réponse est un
  **BLOB** (`ReportContent`).
- `AgentID = UUID` et `JOBID = UUID` ([RFC4122]).

## 2. Ressource (URI)

```
Nodes(AgentId={AgentId})/Reports(JobId={JobId}))
```

- Description : « Get the report from the server. »
- Verbe autorisé : `GET` — « Gets the report from the server. »

### Codes de statut (ressource)

| Status code | Reason phrase | Description |
|---|---|---|
| 200 | OK | The request completed. |
| 400 | BAD REQUEST | The request could not be understood by the server due to malformed syntax. |
| 401 | NOT AUTHORIZED | The client is not authorized to send the request. |
| 404 | NOT FOUND | The resource is not found. |

## 3. Syntaxe (ABNF)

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

Réponse :

```
DSC-GetReports-Response  = Status-Line DSC-GetReportsResp-Headers DSC-GetReportsResp-Body
DSC-GetReportsResp-Header-REQ  = Content-Length / Content-Type
DSC-GetReportsResp-Header-OPT  = Server
DSC-GetReportsResp-Body = ReportContent ; §3.11.5.1.1.2
```

### Codes de statut (réponse)

| Status code | Description |
|---|---|
| 200 | Request completed. |
| 400 | Bad request. |
| 401 | Not authorized. |
| 404 | The resource is not found. |

## 4. En-têtes

- **Requête** : `Host`, `Accept`, `Content-Type`, `Content-Length` (REQ) ;
  `Connection`, `Expect` (OPT).
- **Réponse** : `Content-Length`, `Content-Type` (REQ) ; `Server` (OPT).

## 5. Corps de requête

> « **There is no information transferred in the request body.** »

## 6. Corps de réponse — `ReportContent`

`ReportContent` représente un **BLOB** (le rapport, tel que le client l'a envoyé).

## 7. Règles de traitement (§3.11.5.1.1.3)

Le client envoie `GetReports` avec `content-type: application/json` et un corps de
§3.11.5.1.1.1. Le serveur répond avec les codes de statut de §3.11.5.1.1.2
(`200`, `400`, `401`, `404`).

- **Abstract Data Model / Timers / Initialization / Higher-Layer Triggered Events /
  Timer Events / Other Local Events : `None.`**

## 8. Notes de mise en œuvre (`go-dsc-pull`)

- **Ajouté dans cette release.** Le serveur implémente
  `GET /PSDSCPullServer.svc/Nodes(AgentId='<agentId>')/Reports(JobId='<jobId>')`.
- **Réponse :** le **JSON complet du rapport** tel que le client l'a envoyé à
  l'origine (le serveur stocke le corps brut dans `reports.raw_json`).
  `Content-Type: application/json`, `ProtocolVersion: 2.0`, `200 OK`.
- **Authentification :** le nœud est lié à l'`agentId` du chemin
  (`verifyNodeCertBinding`) — le certificat présenté doit correspondre au
  thumbprint stocké. Codes `400`, `401`, `403`, `404` selon le cas.
- **Écart vs spec :** §3.11.5.1.1.2 décrit la réponse comme `ReportContent` (un
  blob). Ce serveur renvoie le `raw_json` byte-for-byte, qui est le `ReportContent`
  tel que le client l'a envoyé.
