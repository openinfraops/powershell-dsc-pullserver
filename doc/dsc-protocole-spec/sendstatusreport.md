# SendStatusReport — §3.4 (Versions 1.0/1.1)

> **Objet.** Le client envoie un **rapport de statut** au serveur. C'est l'équivalent
> **legacy** de `SendReport` (v2.0, §3.10). **Non implémenté par `go-dsc-pull`.**

## 1. Résumé

- **Verbe HTTP :** `POST`.
- **Ressource :** `Node(ConfigurationID={ConfigurationId})/SendStatusReport` (le
  tableau « Resource » ; l'ABNF écrit `Nodes(ConfigurationId=...)`).
- **Content-Type :** `application/json`.
- **Schéma :** `StatusReportRequest` → réponse vide (`StatusReportContent`).
- `ConfigurationID = UUID ; [RFC4122]`.

## 2. Ressource (URI)

```
Node(ConfigurationID={ConfigurationId})/SendStatusReport
```

- Verbe autorisé : `POST` — « Posts the data to the server and gets status from the
  server. »

### Codes de statut (ressource)

| Status code | Reason phrase | Description |
|---|---|---|
| 200 | OK | The request completed. |
| 400 | BAD REQUEST | The server could not read the request due to malformed syntax. |
| 404 | NOT FOUND | The resource is not found. |

## 3. Syntaxe (ABNF)

```
DSC-SendStatusReport-Request  =  DSC-SendStatusReport-Req-Line DSC-SendStatusReportSetReq-Headers DSC-SendStatusReportReq-Body
DSC-SendStatusReport-Req-Line  = "POST" SP Request-URI SP HTTP-Version CRLF
DSC-SendStatusReportRequest-URI-End = "Nodes(ConfigurationId=" SQUOTE ConfigurationID SQUOTE RBRACKET FSLASH "SendStatusReport"
SQUOTE = %x27 ; '
RBRACKET = %x29 ; )
FSLASH = %x2F ; /
ConfigurationID = UUID ; [RFC4122]

DSC-SendStatusReportSetReq-Header-REQ    = Host / Accept / ContentType / Content-Length
DSC-SendStatusReportSetReq-Header-OPT    = Connection / Expect
DSC-SendStatusReportReq-Body = StatusReportRequest ; §3.4.5.1.1.1
```

Réponse :

```
DSC-SendStatusReport-Response  = Status-Line DSC-SendStatusReportResp-Headers DSC-SendStatusReportResp-Body
DSC-SendStatusReportResp-Header-REQ  = Content-Length / Content-Type
DSC-SendStatusReportResp-Header-OPT  = Server
DSC-SendStatusReportResp-Body = StatusReportContent ; §3.4.5.1.1.2
```

### Codes de statut (réponse)

| Status code | Description |
|---|---|
| 200 | Request completed. |
| 400 | Bad request. |
| 404 | The resource is not found. |

## 4. Corps de requête — `StatusReportRequest`

| Champ | Description |
|---|---|
| **JobId** | UUID [RFC4122] §3. **MUST** être inclus. |
| **NodeName** | Nom du client. |
| **OperationType** | Type d'opération. |
| **LCMVersion** | Générateur de rapport (2 à 4 groupes de chiffres séparés par `.`). |
| **ReportFormatVersion** | Identifiant du rapport (2 à 4 groupes de chiffres séparés par `.`). |
| **ConfigurationVersion** | 2 à 4 groupes de chiffres séparés par `.`. |
| **IpAddress** | Adresses IP du client séparées par `;`. |
| **StartTime** | Début de l'opération. |
| **EndTime** | Fin de l'opération. |
| **Errors** | Erreurs de l'opération. |
| **StatusData** | Statut de l'opération. |

## 5. Corps de réponse — `StatusReportContent`

**Ne contient aucune donnée** (paquet vide).

## 6. Notes de mise en œuvre (`go-dsc-pull`)

**❌ Non implémenté.** Le LCM doit utiliser `SendReport` (v2.0, §3.10). Voir
[`../dscpull/protocol-implementation.md`](../dscpull/protocol-implementation.md).
