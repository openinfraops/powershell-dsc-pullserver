# RegisterDscAgent — §3.9 (Version 2)

> **Objet.** Enregistrer un client (nœud/LCM) auprès du serveur. C'est le « point
> de registration » qui lie un `AgentId` (UUID) au certificat et aux métadonnées du
> nœud. **C'est l'opération concernée par la validation soft `AgentId`/`NodeName`
> (roadmap item 1, v1.16, log-only).**

## 1. Résumé

- **Verbe HTTP :** `PUT` (`POST` est accepté par le serveur, voir matrice).
- **Ressource :** `Nodes(AgentId={AgentId})`.
- **Content-Type :** `application/json`.
- **Schéma de corps :** `RegisterDscAgentRequest` (voir [json-schema.md](json-schema.md)).
- Le client s'enregistre, le serveur répond `200`/`400`/`404`.

## 2. Ressource (URI)

```
Nodes(AgentId={AgentId})
```

- Description : « Register a client. »
- Verbe autorisé : `PUT` — « Sends the registration to the server. »
- `AgentID = UUID ; as specified in [RFC4122]`.

### Codes de statut (ressource)

| Status Code | Reason Phrase | Description |
|---|---|---|
| 200 | OK | The request completed. |
| 400 | BAD REQUEST | The request could not be understood by the server due to malformed syntax. |
| 404 | NOT FOUND | The resource is not found. |

## 3. Syntaxe (ABNF)

```
DSC-RegisterDscAgent-Request  =  DSC-RegisterDscAgent-Req-Line DSC-RegisterDscAgentReq-Headers
DSC-RegisterDscAgent-Req-Line   = "PUT" SP Request-URI SP HTTP-Version CRLF
Request-URI = Request-URI-Start DSC-RegisterDscAgent-URI-End
DSC-RegisterDscAgent-URI-End = "Nodes(Agentid=" SQUOTE AgentID SQUOTE RBRACKET
SQUOTE = %x27  ; ' (Single Quote)
RBRACKET = %x29 ; ) (Closing Bracket)
FSLASH = %x2F ; / (Forward Slash)
AgentID = UUID ; as specified in [RFC4122]

DSC-RegisterDscAgentReq-Headers = *( DSC-RegisterDscAgentSetReq-Header-REQ
     / DSC-RegisterDscAgentSetReq-Header-OPT )

DSC-RegisterDscAgentSetReq-Header-REQ    = Host / Accept / ContentType / Content-Length
DSC-RegisterDscAgentSetReq-Header-OPT    = Connection / Expect

DSC-RegisterDscAgentReq-Body = RegisterDscAgentRequest ; §3.9.5.1.1.1
```

Réponse :

```
DSC-RegisterDscAgent-Response  = Status-Line DSC-RegisterDscAgentResp-Headers DSC-RegisterDscAgentResp-Body
DSC-RegisterDscAgentResp-Header-REQ  = Content-Length / Content-Type
DSC-RegisterDscAgentResp-Header-OPT  = Server
DSC-RegisterDscAgentResp-Body = RegisterDscAgentContent ; §3.9.5.1.1.2
```

### Codes de statut (réponse)

| Status code | Description |
|---|---|
| 200 | Request completed. |
| 400 | Bad request. |
| 404 | The resource is not found. |

## 4. En-têtes

| En-tête | Usage | Value |
|---|---|---|
| `Host` | REQ | §14.23 [RFC2616] |
| `Accept` | REQ | §14.1 [RFC2616] |
| `Content-Type` | REQ | §2.2.2.1.2 |
| `Content-Length` | REQ | §14.13 [RFC2616] |
| `Connection` | OPT | §14.10 [RFC2616] |
| `Expect` | OPT | §14.20 [RFC2616] |
| — réponse `Content-Length` | REQ | §14.13 [RFC2616] |
| — réponse `Content-Type` | REQ | §2.2.2.1.2 |
| — réponse `Server` | OPT | §14.38 [RFC2616] |

## 5. Corps de requête — `RegisterDscAgentRequest`

Le paquet `RegisterDscAgentRequest` transfère les champs suivants :

| Champ | Description |
|---|---|
| **NodeName** | Identifie le **nom du client**. **Nullable** (`["string","null"]`), non requis. |
| **LCMVersion** | Identifie le générateur de rapport côté client. |
| **ConfigurationNames** | Ensemble de configurations **ciblables** pour ce client. |
| **IpAddress** | Adresses IP du client, séparées par `;`. |
| **AgentInformation** | Valeurs décrivant l'agent : `LCMVersion`, `NodeName`, `IpAddress`. |
| **RegistrationInformation** | `RegistrationMessageType` + `CertificateInformation`. |
| **CertificateInformation** | `FriendlyName`, `Issuer`, `NotAfter`, `NotBefore`, `Subject`, `PublicKey`, `Thumbprint`, `Version`. |
| **PublicKey** | Clé publique du certificat : `base64` de la clé publique **suivie de `;` + OID** de l'algorithme de hachage. |

### Schéma JSON (Appendix A)

Structure réelle (extrait de [json-schema.md](json-schema.md)) :

```json
{
  "title": "RegisterDscAgent request",
  "type": "object",
  "properties": {
    "AgentInformation": {
      "type": "object",
      "properties": {
        "LCMVersion": { "type": [ "string", "null" ] },
        "NodeName":    { "type": [ "string", "null" ] },
        "IPAddress":   { "type": [ "string", "null" ] }
      }
    },
    "RegistrationInformation": {
      "type": "object",
      "properties": {
        "RegistrationMessageType": { "type": [ "string", "null" ] },
        "CertificateInformation": {
          "type": "object",
          "properties": {
            "FriendlyName": { "type": [ "string", "null" ] },
            "Issuer":       { "type": [ "string", "null" ] },
            "NotAfter":     { "type": [ "string", "null" ] },
            "NotBefore":    { "type": [ "string", "null" ] },
            "Subject":      { "type": [ "string", "null" ] },
            "PublicKey":    { "type": [ "string", "null" ] },
            "Thumbprint":   { "type": [ "string", "null" ] },
            "Version":      { "type": [ "integer", "null" ] }
          }
        }
      },
      "ConfigurationNames": { "type": [ "string", "null" ] }
    }
  }
}
```

> **Point d'attention item 1.** `AgentInformation.NodeName` est déclaré
> `["string","null"]` : le schéma **n'exige pas** un nom de nœud. Par ailleurs,
> l'`AgentId` de l'URI doit être un **UUID** (§3.9, `AgentID = UUID`). Le serveur
> fait donc une **validation soft** (audit log-only `agent.register_validation`,
> pas de notification) d'un `AgentId` malformé ou d'un `NodeName` vide, au lieu de
> les rejeter. Voir [`../dscpull/protocol-implementation.md`](../dscpull/protocol-implementation.md#message-headers).

## 6. Corps de réponse — `RegisterDscAgentContent`

`RegisterDscAgentContent` représente un **BLOB** (aucune structure imposée).

## 7. Règles de traitement (§3.9.5.1.1.3)

Le client envoie la requête `RegisterDscAgent` avec `content-type: application/json`
et un corps défini en §3.9.5.1.1.1. Le serveur répond avec les codes de statut de
§3.9.5.1.1 (`200`, `400`, `404`).

- **Timers / Initialization / Higher-Layer Triggered Events / Timer Events / Other
  Local Events : `None.`**

## 8. Notes de mise en œuvre (`go-dsc-pull`)

- Le serveur accepte `PUT` et `POST` sur `/PSDSCPullServer.svc/{node}`.
- `Authorization: Shared <hmac>` est validé (HMAC-SHA256 du corps avec la clé
  d'enregistrement) — §2.2.2.7.
- L'`AgentId` du chemin est parsé et, si présent, utilisé pour la liaison
  certificat (cert binding).
- **v1.16 :** `isValidGUID` (formes dashée/accolée/32-hex) est appelé dans
  `RegisterHandler` ; un `AgentId` non-GUID ou un `NodeName` vide produit une entrée
  d'audit `agent.register_validation` **sans** notification de sécurité. Mode
  strict (rejet `400`) différé à v1.17.
