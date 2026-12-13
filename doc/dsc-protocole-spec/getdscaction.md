# GetDscAction — §3.8 (Version 2.0)

> **Objet.** Le client demande au serveur l'**action** à effectuer (récupérer la
> configuration, mettre à jour la méta-configuration, réessayer, ou OK). C'est
> l'opération que le LCM appelle à chaque cycle de pull **avant** de télécharger la
> configuration.

## 1. Résumé

- **Verbe HTTP :** `POST`.
- **Ressource :** `Nodes(AgentId={AgentId})/GetDscAction`.
- **Content-Type :** `application/json`.
- **Schéma :** `ActionRequest` (requête) → `ActionContent` (réponse).
- Le client peut inclure `ClientStatus` dans le corps de la requête.

## 2. Ressource (URI)

```
Nodes(AgentId={AgentId})/GetDscAction
```

- Description : « Get the action from the server. »
- Verbe autorisé : `POST` — « POSTs the data to the server and gets action from the
  server. »
- `AGENTID = UUID ; as specified in [RFC4122]`.

### Codes de statut (ressource)

| Status code | Reason phrase | Description |
|---|---|---|
| 200 | OK | The request completed. |
| 400 | BAD REQUEST | The request could not be understood by the server due to malformed syntax. |
| 401 | UNAUTHORIZED | The client is not authorized to send the request. |
| 404 | NOT FOUND | The resource is not found. |

## 3. Syntaxe (ABNF)

```
DSC-GetDscAction-Request  =  DSC-GetDscAction-Req-Line DSC-GetDscActionSetReq-Headers DSC-GetDscActionReq-Body
DSC-GetDscAction-Req-Line   = "POST" SP Request-URI SP HTTP-Version CRLF
DSC-GetDscActionRequest-URI-End = "Nodes(AgentId=" SQUOTE AGENTID SQUOTE RBRACKET FSLASH "GetDscAction"
SQUOTE = %x27 ; '
RBRACKET = %x29 ; )
FSLASH = %x2F ; /
AGENTID = UUID ; [RFC4122]

DSC-GetDscActionSetReq-Header-REQ    = Host / Accept / ContentType / Content-Length
DSC-GetDscActionSetReq-Header-OPT    = Connection / Expect
DSC-GetDscActionReq-Body = ActionRequest ; §3.8.5.1.1.1
```

Réponse :

```
DSC-GetDscAction-Response  = Status-Line DSC-GetDscActionResp-Headers DSC-GetDscActionResp-Body
DSC-GetDscActionResp-Header-REQ  = Content-Length / Content-Type
DSC-GetDscActionResp-Header-OPT  = Server
DSC-GetDscActionResp-Body = ActionContent ; §3.8.5.1.1.2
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

## 5. Corps de requête — `ActionRequest`

| Champ | Description |
|---|---|
| **ClientStatus** | Tableau (`array`, `minItems:1`, `uniqueItems`) des éléments suivants : |
| ↳ `Checksum` | checksum (§2.2.2.2) |
| ↳ `ChecksumAlgorithm` | algorithme (§2.2.2.3), `SHA-256` |
| ↳ `ConfigurationName` | nom opaque (§2.2.2.4) |

## 6. Corps de réponse — `ActionContent`

| Champ | Description |
|---|---|
| **NodeStatus** | `MUST` être `GetConfiguration`, `UpdateMetaConfiguration`, `Retry` ou `OK`. |
| **Details** | Tableau (`required: false`) de : |
| ↳ `ConfigurationName` | nom opaque (§2.2.2.4) |
| ↳ `Status` | `MUST` être `GetConfiguration`, `UpdateMetaConfiguration`, `Retry` ou `OK` |

### Schéma JSON (Appendix A)

```json
{
  "title": "GetDscAction request schema (AgentID)",
  "type": "object",
  "properties": {
    "ClientStatus": { "type": "array", "minItems": 1, "uniqueItems": true,
      "items": [ { "type": "object",
        "properties": {
          "Checksum": { "type": [ "string", "null" ] },
          "ConfigurationName": { "type": [ "string", "null" ] },
          "ChecksumAlgorithm": { "enum": [ "SHA-256" ] } } } ] } } }
}
```

```json
{
  "title": "GetDscAction response",
  "type": "object",
  "properties": {
    "NodeStatus": { "enum": [ "OK", "RETRY", "GetConfiguration", "UpdateMetaConfiguration" ] },
    "Details": { "type": "array", "required": false,
      "items": [ { "type": "object", "required": true,
        "properties": {
          "ConfigurationName": { "type": "string", "required": true },
          "Status": { "enum": [ "OK", "RETRY", "GetConfiguration", "UpdateMetaConfiguration" ] } } } ] } } }
}
```

## 7. Règles de traitement (§3.8.5.1.1.3)

Le client envoie `GetDscAction` avec `content-type: application/json` et un corps de
§3.8.5.1.1.1. Le client **PEUT** inclure `ClientStatus` dans le corps. Le serveur
répond avec `content-type: application/json` et le corps de §3.8.5.1.1.2.

- **Abstract Data Model / Timers / Initialization / Higher-Layer Triggered Events /
  Timer Events / Other Local Events : `None.`**

## 8. Notes de mise en œuvre (`go-dsc-pull`)

- Le serveur implémente `POST /PSDSCPullServer.svc/{id}/GetDscAction`.
- La décision d'action (config vs. méta-config vs. recompile) est pilotée par l'état
  du nœud (`needs_recompile`, `force_cert_rotation`, cohérence `ConfigurationName`).
- Cet endpoint reçoit aussi l'en-tête `DSC-certificateRotation` (renouvellement)
  quand applicable.
