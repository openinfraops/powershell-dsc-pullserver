# SendReport — §3.10 (Version 2.0)

> **Objet.** Le client envoie au serveur un **rapport de statut** (l'état d'une
> opération : configuration appliquée, erreurs, redémarrage demandé…). C'est
> l'équivalent v2.0 de l'ancien `SendStatusReport` (v1.x).

## 1. Résumé

- **Verbe HTTP :** `POST`.
- **Ressource :** `Nodes(AgentID={AgentId})/SendReport` (le tableau « Resource »
  écrit `Nodes(AgentID=...)` ; l'ABNF écrit `Node(AgentId=...)`).
- **Content-Type :** `application/json`.
- **Schéma :** `ReportRequest` → réponse vide (`ReportContent`).
- Le client **MUST** inclure `JobId` dans le corps de la requête.

## 2. Ressource (URI)

```
Nodes(AgentID={AgentId})/SendReport
```

- Description : « Send the status report to the server. »
- Verbe autorisé : `POST` — « Posts the data to the server and gets status from the
  server. »
- `AgentID = UUID ; as specified in [RFC4122]`.

### Codes de statut (ressource)

| Status code | Reason phrase | Description |
|---|---|---|
| 200 | OK | The request completed. |
| 400 | BAD REQUEST | The server could not read the request due to malformed syntax. |
| 401 | UNAUTHORIZED | The client is not authorized to send a report. |
| 404 | NOT FOUND | The resource is not found. |

## 3. Syntaxe (ABNF)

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

Réponse :

```
DSC-SendReport-Response  = Status-Line DSC-SendReportResp-Headers DSC-SendReportResp-Body
DSC-SendReportResp-Header-REQ  = Content-Length / Content-Type
DSC-SendReportResp-Header-OPT  = Server
DSC-SendReportResp-Body = ReportContent ; §3.10.5.1.1.2
```

### Codes de statut (réponse)

| Status code | Description |
|---|---|
| 200 | Request completed. |
| 400 | Bad request. |
| 401 | Unauthorized. |
| 404 | The resource is not found. |

## 4. En-têtes

- **Requête** : `Host`, `Accept`, `Content-Type`, `Content-Length` (REQ) ;
  `Connection`, `Expect` (OPT).
- **Réponse** : `Content-Length`, `Content-Type` (REQ) ; `Server` (OPT).

## 5. Corps de requête — `ReportRequest`

| Champ | Description | Type (schema) |
|---|---|---|
| **JobId** | UUID [RFC4122] §3. **REQUIS** (`"required":"true"`). | `["string","null"]` |
| **OperationType** | Identifie le type d'opération. | `["string","null"]` |
| **RefreshMode** | `Push` ou `Pull`. | `enum ["Push","Pull"]` |
| **Status** | Statut de l'opération courante. | `["string","null"]` |
| **LCMVersion** | Générateur de rapport côté client. | `["string","null"]` |
| **ReportFormatVersion** | Identifiant du rapport. | `["string","null"]` |
| **ConfigurationVersion** | 2 à 4 groupes de chiffres séparés par `.`. | `["string","null"]` |
| **NodeName** | Nom du client. | `["string","null"]` |
| **IpAddress** | Adresses IP du client séparées par `;`. | `["string","null"]` |
| **StartTime** | Début de l'opération. | `["string","null"]` |
| **EndTime** | Fin de l'opération. | `["string","null"]` |
| **RebootRequested** | `True` / `False`. | `enum ["True","False"]` |
| **Errors** | Erreurs de l'opération. | `["string","null"]` |
| **StatusData** | Statut de l'opération. | `["string","null"]` |
| **AdditionalData** | Tableau de paires clé/valeur. | `array` (Key/Value, `required`) |

### Schéma JSON (Appendix A)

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

## 6. Corps de réponse — `ReportContent`

`ReportContent` **ne contient aucune donnée** (paquet vide).

## 7. Règles de traitement (§3.10.5.1.1.3)

Le client envoie `SendReport` avec `content-type: application/json` et un corps de
§3.10.5.1.1.1. Le client **MUST** inclure `JobId`. Le serveur répond avec les codes
de statut de §3.10.5.1.1 (`200`, `400`, `401`, `404`).

- **Abstract Data Model / Timers / Initialization / Higher-Layer Triggered Events /
  Timer Events / Other Local Events : `None.`**

## 8. Notes de mise en œuvre (`go-dsc-pull`)

- Le serveur implémente `POST /PSDSCPullServer.svc/{node}/SendReport`.
- Le **corps brut** (`raw_json`) est conservé tel quel pour être restitué par
  `GetReports` (le serveur renvoie le rapport byte-for-byte).
- Le rapport alimente la détection de drift et le statut `has_error_last_report` du
  nœud. `RebootRequested`/`SaveMode` pilotent la recompilation.
- Le client est **lié** au `agentId` du chemin (vérification de la liaison
  certificat), avec les codes `400`/`401`/`403`/`404` adaptés.
