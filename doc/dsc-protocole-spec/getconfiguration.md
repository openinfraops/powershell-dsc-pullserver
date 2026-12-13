# GetConfiguration — §3.6 (Version 2.0) & §3.1 (Versions 1.0/1.1)

> **Objet.** Le client récupère la **configuration MOF** du serveur. Il s'agit d'un
> téléchargement binaire (BLOB). Deux variantes existent :
> - **v2.0 (§3.6)** — indexé par `AgentId` + `ConfigurationName` ;
> - **v1.0/1.1 (§3.1)** — indexé par `ConfigurationId` + `ConfigurationName`.

---

## Variante v2.0 — §3.6

### 1. Résumé

- **Verbe HTTP :** `GET`.
- **Ressource :** `Nodes(AgentId={AgentId})/Configurations(ConfigurationName={ConfigurationName})/ConfigurationContent`.
- **Content-Type :** `application/octet-stream`.
- **Corps de requête :** aucun.
- **Corps de réponse :** BLOB (`Configuration`).

### 2. Ressource (URI)

```
Nodes(AgentId={AgentId})/ Configurations(ConfigurationName={ConfigurationName})/ConfigurationContent
```

- Description : « Gets the configuration from the server. »
- Verbe autorisé : `GET` — « Gets the configuration from the server. »
- `AGENTID = UUID ; [RFC4122]` ; `CONFIGURATIONNAME` défini en §2.2.2.4.

#### En-tête de requête

| En-tête | Usage | Value |
|---|---|---|
| `ProtocolVersion` | Required | §2.2.2.5 |

#### Codes de statut (ressource)

| Status code | Reason phrase | Description |
|---|---|---|
| 200 | OK | Returned when the request is completed. |
| 400 | BAD REQUEST | The request could not be understood by the server due to malformed syntax. |
| 401 | UNAUTHORIZED | The client is not authorized. |
| 404 | NOT FOUND | Returned when the resource is not found. |

#### En-têtes de réponse

| En-tête | Usage | Value |
|---|---|---|
| `checksum` | Required | §2.2.2.2 |
| `checksumalgorithm` | Required | §2.2.2.3 |
| `configurationname` | Optional | §2.2.2.4 |
| `protocolversion` | Required | §2.2.2.5 |

### 3. Syntaxe (ABNF)

```
DSC-GetConfiguration-Request    =  DSC-GetConfiguration-Req-Line DSC-GetConfigurationSetReq-Headers
DSC-GetConfiguration-Req-Line   = "GET" SP Request-URI SP HTTP-Version CRLF
DSC-GetConfigurationRequest-URI-End = "Nodes(AgentId=" SQUOTE AGENTID SQUOTE RBRACKET FSLASH (ConfigurationName=" SQUOTE CONFIGURATIONNAME SQUOTE RBRACKET FSLASH "ConfigurationContent"
SQUOTE = %x27 ; '
RBRACKET = %x29 ; )
FSLASH = %x2F ; /
AGENTID = UUID ; [RFC4122]
CONFIGURATIONNAME as defined in section 2.2.2.4

DSC-GetConfigurationSetReq-Header-REQ    = Host
DSC-GetConfigurationSetReq-Header-OPT    = Connection / ConfigurationName
```

Réponse :

```
DSC-GetConfiguration-Response  = Status-Line DSC-GetConfigurationResp-Headers DSC-GetConfigurationResp-Body
DSC-GetConfigurationResp-Header-REQ  = Content-Length / Content-Type / Checksum / ChecksumAlgorithm
DSC-GetConfigurationResp-Header-OPT  = Server
DSC-GetConfigurationResp-Body = Configuration ; §3.6.5.2.2
```

#### Codes de statut (réponse)

| Status code | Description |
|---|---|
| 200 | Request completed. |
| 400 | Bad request. |
| 401 | Not authorized. |
| 404 | The resource is not found. |

### 5. Modèle de données & règles de traitement (§3.6.5.2.3)

- **ConfigurationTable** (abstrait) — chaque entrée contient :
  - `ServerAgentId` : combinaison unique de l'`AgentId` (§2.2.3.4) et du
    `ConfigurationName` (§2.2.2.4). L'`AgentId` **MUST NOT** être vide.
  - `ServerConfigurationData` : un BLOB passé tel quel aux couches supérieures.
- Le serveur **MUST** faire correspondre l'`AgentId` de l'URL et, si présent, le
  `ConfigurationName` des en-têtes avec `ServerAgentId`. Comparaison **insensible à
  la casse** (ordinal). Correspondance trouvée → `200` + `ServerConfigurationData` ;
  pas de correspondance → `404`.
- **Checksum :** le serveur **MUST** envoyer `checksum` et `ChecksumAlgorithm`, et
  **MUST** envoyer `ProtocolVersion`. Génération : hasher le corps de réponse avec
  `ChecksumAlgorithm` ([RFC4634] §4.1) puis encoder en **base16** ([RFC4648] §8).
- **Timers / Initialization / Higher-Layer Triggered Events / Timer Events / Other
  Local Events : `None.`**

---

## Variante v1.0/1.1 — §3.1

### 1. Résumé

- **Verbe HTTP :** `GET`.
- **Ressource :** `Action(ConfigurationId={ConfigurationId})/ConfigurationContent`.
- **Content-Type :** `application/octet-stream`.
- **Corps de requête :** aucun. **Corps de réponse :** BLOB (`Configuration`).
- C'est la variante **legacy** (remplacée par §3.6 en v2.0).

### 2. Ressource (URI)

```
Action(ConfigurationId={ConfigurationId})/ConfigurationContent
```

- Verbe autorisé : `GET` — « Gets the configuration from the server. »
- `CONFIGURATIONID = UUID ; [RFC4122]`.

#### En-tête de requête

| En-tête | Usage | Value |
|---|---|---|
| `ConfigurationName` | Optional | §2.2.2.4 |

#### Codes de statut (ressource)

| Status code | Reason phrase | Description |
|---|---|---|
| 200 | OK | Returned when the request is completed. |
| 400 | BAD REQUEST | The request could not be understood by the server due to malformed syntax. |
| 404 | NOT FOUND | Returned when the resource is not found. |

### 3. Syntaxe (ABNF)

```
DSC-GetConfiguration-Request    =  DSC-GetConfiguration-Req-Line DSC-GetConfigurationSetReq-Headers
DSC-GetConfiguration-Req-Line   = "GET" SP Request-URI SP HTTP-Version CRLF
DSC-GetConfigurationRequest-URI-End = "Action(ConfigurationId=" SQUOTE CONFIGURATIONID SQUOTE RBRACKET FSLASH "ConfigurationContent"
SQUOTE = %x27 ; '
RBRACKET = %x29 ; )
FSLASH = %x2F ; /
CONFIGURATIONID = UUID ; [RFC4122]

DSC-GetConfigurationSetReq-Header-REQ    = Host
DSC-GetConfigurationSetReq-Header-OPT    = Connection / ConfigurationName
```

Réponse :

```
DSC-GetConfiguration-Response  = Status-Line DSC-GetConfigurationResp-Headers DSC-GetConfigurationResp-Body
DSC-GetConfigurationResp-Header-REQ  = Content-Length / Content-Type / Checksum / ChecksumAlgorithm
DSC-GetConfigurationResp-Header-OPT  = Server
DSC-GetConfigurationResp-Body = Configuration ; §3.1.5.1.1.2
```

#### Codes de statut (réponse)

| Status code | Description |
|---|---|
| 200 | Request completed. |
| 400 | Bad request. |
| 404 | The resource is not found. |

### 5. Modèle de données & règles de traitement (§3.1.5.1.1.3)

- **ConfigurationTable** (abstrait) :
  - `ServerConfigurationId` : combinaison unique `ConfigurationId` (§2.2.3.1) +
    `ConfigurationName` (§2.2.2.4). L'`ConfigurationId` **MUST NOT** être vide.
  - `ServerConfigurationData` : BLOB.
- Le serveur **MUST** faire correspondre `ConfigurationId` de l'URL et, si présent,
  `ConfigurationName` des en-têtes. Comparaison insensible à la casse. → `200`/`404`.
- **Checksum :** envoyer `checksum` et `ChecksumAlgorithm` ; génération identique à
  la v2.0.
- **Timers / Initialization / Higher-Layer Triggered Events / Timer Events / Other
  Local Events : `None.`**

---

## Notes de mise en œuvre (`go-dsc-pull`)

| Variante | Statut | Détail |
|---|---|---|
| GetConfiguration v2.0 | ✅ | `GET /PSDSCPullServer.svc/{node}/{config}/ConfigurationContent` |
| GetConfiguration v1.0/1.1 | ⚠️ | Sert la réponse **v2.0** quel que soit le versionnage déclaré du client. |

- L'en-tête `Content-Type` de la réponse est `application/octet-stream`, avec
  `Checksum`, `ChecksumAlgorithm` (`SHA-256`) et `ProtocolVersion: 2.0`.
- La correspondance `AgentId`/`ConfigurationName` est insensible à la casse
  (ordinal), conformément au spec.
- Écart v1.x : le serveur ne distingue pas v1.0/1.1 de v2.0 pour cette route.
