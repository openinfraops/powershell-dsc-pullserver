# GetModule — §3.7 (Version 2.0) & §3.2 (Versions 1.0/1.1)

> **Objet.** Le client récupère un **module** (DSC resource) auprès du serveur.
> Deux variantes existent :
> - **v2.0 (§3.7)** — indexé par `ModuleName` + `ModuleVersion` ;
> - **v1.0/1.1 (§3.2)** — indexé par `ConfigurationId` + `ModuleName` +
>   `ModuleVersion`.

---

## Variante v2.0 — §3.7

### 1. Résumé

- **Verbe HTTP :** `GET`.
- **Ressource :** `Modules(ModuleName={moduleName},ModuleVersion={moduleVersion})/ModuleContent`.
- **Content-Type :** `application/octet-stream`.
- **Corps de requête :** aucun. **Corps de réponse :** BLOB (`ModuleData`).

### 2. Ressource (URI)

```
Modules(ModuleName={moduleName},ModuleVersion={moduleVersion})/ModuleContent
```

- Description : « Get the module from the server. »
- Verbe autorisé : `GET` — « Gets the module from the server. »
- `ModuleName` défini en §2.2.3.2 ; `MODULEVERSION` = `*(DIGIT) [ "." *(DIGIT)]`.

#### Codes de statut (ressource)

| Status code | Reason phrase | Description |
|---|---|---|
| 200 | OK | Request completed. |
| 400 | BAD REQUEST | The request could not be understood by the server due to malformed syntax. |
| 401 | NOT AUTHORIZED | The client is not authorized. |
| 404 | NOT FOUND | Used in cases where the resource is not found. |

#### En-têtes de réponse

| En-tête | Usage | Value |
|---|---|---|
| `AgentId` | Required | §2.2.2.6 |
| `checksum` | Required | §2.2.2.2 |
| `checksumalgorithm` | Required | §2.2.2.3 |
| `protocolversion` | Required | §2.2.2.5 |

### 3. Syntaxe (ABNF)

```
DSC-GetModule-Request    =  DSC-GetModule-Req-Line DSC-GetModuleSetReq-Headers
DSC-GetModule-Req-Line   = "GET" SP Request-URI SP HTTP-Version CRLF
DSC-GetModuleRequest-URI-End = "Modules(ModuleName=" SQUOTE ModuleName SQUOTE ",ModuleVersion=" SQUOTE MODULEVERSION SQUOTE RBRACKET FSLASH "ModuleContent"
SQUOTE = %x27 ; '
ModuleName = ModuleName; as specified in section 2.2.3.2
MODULEVERSION = *(DIGIT) [ "." *(DIGIT)]
RBRACKET = %x29 ; )
FSLASH = %x2F ; /

DSC-GetModuleSetReq-Header-REQ    = Host
DSC-GetModuleSetReq-Header-OPT    = Connection
```

Réponse :

```
DSC-GetModule-Response  = Status-Line DSC-GetModuleResp-Headers DSC-GetModuleResp-Body
DSC-GetModuleResp-Header-REQ  = Content-Length / Content-Type / Checksum / ChecksumAlgorithm
DSC-GetModuleResp-Header-OPT  = Server
DSC-GetModuleResp-Body = ModuleData ; §3.7.5.1.1.2
```

#### Codes de statut (réponse)

| Status code | Description |
|---|---|
| 200 | Request completed. |
| 400 | Bad request. |
| 401 | Not authorized. |
| 404 | The resource is not found. |

### 5. Modèle de données & règles de traitement (§3.7.5.1.1.3)

- **ModuleTable** (abstrait) :
  - `ServerAgentId` : l'`AgentId` (§2.2.2.6).
  - `ServerModuleName` : le `ModuleName` (§2.2.3.2). **MUST NOT** être vide.
  - `ServerModuleVersion` : le `ModuleVersion` (§2.2.3.3).
  - `ServerModuleData` : BLOB.
- Le serveur **MUST** faire correspondre `ModuleName` avec `ServerModuleName`, et
  `ModuleVersion` avec `ServerModuleVersion`. Comparaison insensible à la casse
  (ordinal). Pour un `ServerAgentId`, la combinaison `ServerModuleName`/
  `ServerModuleVersion` est **unique**. Correspondance → `200` + `ModuleData` ; sinon
  → `404`.
- **Checksum :** envoyer `checksum`, `ChecksumAlgorithm`, `ProtocolVersion` ;
  génération identique (hachage + base16).
- **Timers / Initialization / Higher-Layer Triggered Events / Timer Events / Other
  Local Events : `None.`**

---

## Variante v1.0/1.1 — §3.2

### 1. Résumé

- **Verbe HTTP :** `GET`.
- **Ressource :** `Module(ConfigurationId={ConfigurationId},ModuleName={moduleName},ModuleVersion={moduleVersion})/ModuleContent`.
- **Content-Type :** `application/octet-stream`.
- Variante **legacy** (remplacée par §3.7 en v2.0).

### 2. Ressource (URI)

```
Module(ConfigurationId={ConfigurationId},ModuleName={moduleName},ModuleVersion={moduleVersion})/ModuleContent
```

- Verbe autorisé : `GET`.

### 3. Syntaxe (ABNF)

```
DSC-GetModuleRequest-URI-End = "Module(ConfigurationId=" SQUOTE CONFIGURATIONID SQUOTE
    ",ModuleName=" SQUOTE MODULENAME SQUOTE ",ModuleVersion=" SQUOTE MODULEVERSION SQUOTE RBRACKET FSLASH "ModuleContent"
```

- `CONFIGURATIONID = UUID` ; `ModuleName` (§2.2.3.2) ; `ModuleVersion` (§2.2.3.3).

---

## Notes de mise en œuvre (`go-dsc-pull`)

| Variante | Statut | Détail |
|---|---|---|
| GetModule v2.0 | ✅ | `GET /PSDSCPullServer.svc/{module}/ModuleContent` |
| GetModule v1.0/1.1 | ❌ | Seul le format v2.0 est servi. |

- L'en-tête `Content-Type` de la réponse est `application/octet-stream`, avec
  `Checksum` + `ChecksumAlgorithm` + `ProtocolVersion: 2.0` (et `AgentId`).
- La correspondance `ModuleName`/`ModuleVersion` est insensible à la casse
  (ordinal), conformément au spec.
- Écart : le serveur ne sert pas la route legacy v1.x (module indexé par
  `ConfigurationId`).
