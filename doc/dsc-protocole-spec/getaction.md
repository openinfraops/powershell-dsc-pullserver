# GetAction — §3.3 (Versions 1.0/1.1)

> **Objet.** Le client demande au serveur l'**action** à effectuer (récupérer la
> configuration, réessayer, ou OK). C'est l'équivalent **legacy** de `GetDscAction`
> (v2.0, §3.8). **Non implémenté par `go-dsc-pull`.**

## 1. Résumé

- **Verbe HTTP :** `POST`.
- **Ressource :** `Action(ConfigurationId={ConfigurationId})/GetAction`.
- **Content-Type :** `application/json`.
- **Schéma :** `ActionRequest` (requête) → `ActionContent` (réponse).
- `CONFIGURATIONID = UUID ; [RFC4122]`.

## 2. Ressource (URI)

```
Action(ConfigurationId={ConfigurationId})/GetAction
```

- Verbe autorisé : `POST` — « POSTs the data to the server and gets action from the
  server. »

### Codes de statut (ressource)

| Status code | Reason phrase | Description |
|---|---|---|
| 200 | OK | The Request completed. |
| 400 | BAD REQUEST | The request could not be understood by the server due to malformed syntax. |
| 404 | NOT FOUND | The resource is not found. |

## 3. Syntaxe (ABNF)

```
DSC-GetAction-Request  =  DSC-GetAction-Req-Line DSC-GetActionSetReq-Headers DSC-GetActionReq-Body
DSC-GetAction-Req-Line   = "POST" SP Request-URI SP HTTP-Version CRLF
DSC-GetActionRequest-URI-End = "Action(ConfigurationId=" SQUOTE CONFIGURATIONID SQUOTE RBRACKET FSLASH "GetAction"
CONFIGURATIONID = UUID ; [RFC4122]

DSC-GetActionSetReq-Header-REQ    = Host / Accept / ContentType / Content-Length
DSC-GetActionSetReq-Header-OPT    = Connection / Expect
DSC-GetActionReq-Body = ActionRequest ; §3.3.5.1.1.1
```

Réponse :

```
DSC-GetAction-Response  = Status-Line DSC-GetActionResp-Headers DSC-GetActionResp-Body
DSC-GetActionResp-Header-REQ  = Content-Length / Content-Type
DSC-GetActionResp-Header-OPT  = Server
DSC-GetActionResp-Body = ActionContent ; §3.3.5.1.1.2
```

### Codes de statut (réponse)

| Status code | Description |
|---|---|
| 200 | Request completed. |
| 400 | Bad request. |
| 404 | The resource is not found. |

## 4. Corps de requête — `ActionRequest`

| Champ | Description |
|---|---|
| **Checksum** | Checksum (§2.2.2.2). **MUST** être inclus. |
| **ChecksumAlgorithm** | Algorithme (§2.2.2.3). **MUST** être inclus. |
| **NodeCompliant** | `TRUE` ou `FALSE`. |
| **StatusCode** | Nombre entre –2147483648 et 2147483647. **SHOULD** être inclus. |
| **ConfigurationName** | Nom opaque (§2.2.2.4). |

## 5. Corps de réponse — `ActionContent`

| Champ | Description |
|---|---|
| **Value** | `MUST` être `GetConfiguration`, `Retry` (product behavior `<7>`) ou `OK`. |

## 6. Notes de mise en œuvre (`go-dsc-pull`)

**❌ Non implémenté.** Le LCM doit utiliser `GetDscAction` (v2.0, §3.8). Voir
[`../dscpull/protocol-implementation.md`](../dscpull/protocol-implementation.md).
