# Commun : transport, en-têtes HTTP, paramètres d'URI

Référence transverse du protocole MS-DSCPM (§2). Toutes les opérations s'appuient
sur ces définitions. Les numéros de section correspondent à la révision
2024-04-23.

---

## 2.1 Transport (§2.1)

- Le protocole utilise **HTTP 1.1** ([RFC2616]) comme couche de transport.
- **Aucun port TCP n'est réservé** pour ce protocole. Le port **80** est
  couramment utilisé (beaucoup de proxy HTTP ne transfèrent que le trafic HTTP sur
  le port 80).
- Le protocole utilise la fonctionnalité d'**authentification d'accès HTTP**
  ([RFC2616] §11).
- Types de données communes : **None.** — Namespaces : **None.**

## 1.7 Versioning et négociation de capacité (§1.7)

**None.** Il n'y a pas de négociation de version formelle. La version est véhiculée
par l'en-tête `ProtocolVersion`, dont la valeur est « codée en dur » à `2.0`
(§2.2.2.5). Un serveur v2.0 sert donc les clients v2.0 ; les clients v1.x qui ne
parlent que `GetConfiguration`/`GetModule` reçoivent la réponse au format v2.0.

---

## 2.2.2 En-têtes HTTP (§2.2.2)

Le protocole utilise les en-têtes existants de [RFC2616]. Sauf indication
contraire, les en-têtes définis ici sont utilisés dans les messages **requête** et
**réponse**. Un en-tête non défini dans cette section (ou hors contexte, par
exemple un en-tête « requête seule » reçu dans une réponse) est interprété selon
[RFC2616]. La syntaxe est exprimée en **ABNF** ([RFC4234]).

| En-tête | Section | Type | Usage | Exemple (spec) |
|---|---|---|---|---|
| `Content-Type` | §2.2.2.1 | En-tête | corps GET/POST | `application/octet-stream` · `application/json;charset=UTF-8` |
| `Checksum` | §2.2.2.2 | Réponse | GET module/config | `"ef52442708671f7af8dc5a1fc444a601fa25d8290d6b91cda945427b26e07a15"` |
| `ChecksumAlgorithm` | §2.2.2.3 | Réponse | algorithme du checksum | `"SHA-256"` |
| `ConfigurationName` | §2.2.2.4 | Requête | GET configuration | `"SubPart1"` |
| `ProtocolVersion` | §2.2.2.5 | Requête+réponse | version du protocole | `"2.0"` |
| `AgentId` | §2.2.2.6 | Requête | identité du nœud | `"34C8104D-F7BA-4672-8226-0809B0A3BEC3"` |
| `Authorization` | §2.2.2.7 | Requête | authentification `Shared` | `"Shared GKtPgocze1AM/pgc3LQzyGpDCRs15KoKx/2eXxlL8+w="` |
| `DSC-certificateRotation` | §2.2.2.8 | Réponse | solliciter la rotation | `"True"` |

### 2.2.2.1 Content-Type

```
Content-Type  = "Content-Type: " "application/octet-stream" CRLF /
                "Content-Type: " "application/json" [";charset=UTF-8"] CRLF
```

- `application/octet-stream` : défini pour une **requête** au serveur et une
  **réponse GET** (module ou configuration).
- `application/json` : défini pour une **requête** au serveur et une **réponse
  POST**.

### 2.2.2.2 Checksum

```
Checksum = "Checksum:" Check-SumValue CRLF
Check-SumValue = DQUOTE Check-basevalue DQUOTE / DQUOTE DQUOTE
Check-basevalue = BASE16 ; [RFC4648]
```

- Valeur **base16** (hexadécimale) du hachage du corps de la réponse.
- Une chaîne vide (`""`) est permise.

### 2.2.2.3 ChecksumAlgorithm

```
ChecksumAlgorithm = "ChecksumAlgorithm:" DQUOTE Check-sumAlgorithmvalue DQUOTE CRLF
Check-sumAlgorithmvalue = "SHA-256" ; [RFC4634]
```

### 2.2.2.4 ConfigurationName

```
ConfigurationName = "ConfigurationName:" DQUOTE Configuration-Namevalue DQUOTE CRLF
Configuration-Namevalue = Element *(Element)
Element = DIGIT / ALPHA
```

### 2.2.2.5 ProtocolVersion

```
ProtocolVersion = "ProtocolVersion:" DQUOTE ProtocolVersion-Namevalue DQUOTE CRLF
ProtocolVersion-Namevalue = Element *(Element)
Element = DIGIT
```

Valeur courante **codée en dur** : `"2.0"`.

### 2.2.2.6 AgentId

```
AgentId = "AgentId:" DQUOTE AgentId-Namevalue DQUOTE CRLF
AgentId-Namevalue ":" Element *(Element)
Element = DIGIT / ALPHA / "-"
```

L'en-tête `AgentId` est un **GUID unique** généré une fois et stocké dans le
Registre. Exemple du spec : `"34C8104D-F7BA-4672-8226-0809B0A3BEC3"` (forme
non-accolée).

### 2.2.2.7 Authorization

```
Authorization = "Authorization:" Shared DQUOTE Authorization-Namevalue DQUOTE CRLF
Authorization-Namevalue = A signature generated from an HMAC hash of the request body
Element = DIGIT / ALPHA / "-" / "+"
```

La clé d'autorisation `Shared` est générée **pendant l'enregistrement** et sert à
vérifier la charge utile envoyée au serveur.

### 2.2.2.8 DSC-certificateRotation

```
DSC-certificateRotation = "DSC-certificateRotation:" DQUOTE DSC-certificateRotation-Namevalue DQUOTE CRLF
DSC-certificateRotation-Namevalue = "True"
```

Le serveur peut (**MAY**) envoyer cet en-tête de réponse pour tout message sauf
`CertificateRotation` (§3.12) et `RegisterDscAgent` (§3.9). La seule valeur
autorisée est `True` ; les autres sont réservées. `True` indique que le client
**doit** (SHOULD) tenter le message `CertificateRotation`.

---

## 2.2.3 Paramètres d'URI communs (§2.2.3)

Tableau récapitulatif des paramètres d'URI définis par le protocole :

| Paramètre | Section | Définition |
|---|---|---|
| `ConfigurationId` | §2.2.3.1 | UUID [RFC4122] §3 |
| `ModuleName` | §2.2.3.2 | chaîne `DIGIT / ALPHA / "_"` |
| `ModuleVersion` | §2.2.3.3 | 2 à 4 groupes de chiffres séparés par `.`, ou vide |
| `AgentId` | §2.2.3.4 | GUID unique [RFC4122], forme **accolée** dans l'URI |

### 2.2.3.1 ConfigurationId

`ConfigurationId` est un **UUID** ([RFC4122] §3).

### 2.2.3.2 ModuleName

```
MODULENAME = Element *(Element)
Element = DIGIT / ALPHA / "_"
```

### 2.2.3.3 ModuleVersion

```
MODULEVERSION = SQUOTE MULTIDIGIT "." MULTIDIGIT SQUOTE
              / SQUOTE MULTIDIGIT "." MULTIDIGIT "." MULTIDIGIT SQUOTE
              / SQUOTE MULTIDIGIT "." MULTIDIGIT "." MULTIDIGIT "." MULTIDIGIT SQUOTE
              / SQUOTE SQUOTE (NULL character)
MULTIDIGIT = DIGIT *[DIGIT]
```

Peut être une chaîne vide ou **deux à quatre groupes de chiffres** séparés par un
point.

### 2.2.3.4 AgentId

```
AgentId: "AgentId" : DQUOTE AgentId-Namevalue DQUOTE CRLF
AgentId-Namevalue: Element . *(Element)
Element: DIGIT / ALPHA
```

C'est un **GUID unique** généré une fois et stocké dans le Registre. Exemple du
spec (forme **accolée**, utilisée dans l'URI) :
`"{34C8104D-F7BA-4672-8226-0809B0A3BEC3}"`.

> ⚠️ **Formes de GUID.** L'en-tête (§2.2.2.6) et le paramètre d'URI (§2.2.3.4)
> présentent le même GUID sous deux formes : **sans accolades** dans l'en-tête,
> **avec accolades** dans l'URI. Tout validateur de format doit accepter les
> quatre variantes : dashée canonique, dashée accolée, 32-hex sans tirets. On
> s'appuie sur `isValidGUID` (soft validation, v1.16).

---

## Algorithme de checksum (règles MUST côté serveur)

Pour `GetConfiguration` et `GetModule`, le serveur **MUST** envoyer `Checksum` et
`ChecksumAlgorithm` dans les en-têtes de réponse, puis générer le checksum :

1. calculer le hachage du **corps de la réponse** avec l'algorithme de
   `ChecksumAlgorithm` ([RFC4634] §4.1) ;
2. encoder le hachage en **base16** ([RFC4648] §8).

---
*Sections référencées : §1.7, §2.1, §2.2.2, §2.2.3.*
