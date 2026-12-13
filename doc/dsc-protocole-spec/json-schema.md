# Appendix A — Full JSON Schema (§6)

Schémas JSON complets du protocole MS-DSCPM (révision 2024-04-23). Ce sont les
**structures de corps** de requête/réponse pour chaque opération. Les titres
(`"title"`) sont ceux du spec.

> **Rappels :** les champs `["string","null"]` sont **nullable** (pas obligatoires).
> Les `"required": "true"` (sous forme de chaîne, comme dans le spec) marquent les
> champs obligatoires.

---

## 1. GetAction request (v1.0/1.1) — §3.3

```json
{
  "title": "GetAction request schema",
  "type": "object",
  "properties": {
    "Checksum":           { "type": ["string","null"] },
    "ConfigurationName":  { "type": ["string","null"] },
    "NodeCompliant":      { "type": "boolean" },
    "ChecksumAlgorithm":  { "enum": ["SHA-256"], "description": "Checksum algorithm used to generate checksum" },
    "StatusCode":         { "type": "integer" }
  },
  "required": ["Checksum", "NodeCompliant", "ChecksumAlgorithm"]
}
```

## 2. GetAction response (v1.0/1.1) — §3.3

```json
{
  "title": "GetAction response",
  "type": "object",
  "properties": {
    "value": { "enum": ["OK", "GetConfiguration", "Retry", "UpdateMetaConfiguration"], "required": "true" }
  }
}
```

## 3. GetDscAction request (v2.0) — §3.8

```json
{
  "title": "GetDscAction request schema (AgentID)",
  "type": "object",
  "properties": {
    "ClientStatus": {
      "type": "array",
      "minItems": 1,
      "items": [ {
        "type": "object",
        "properties": {
          "Checksum":           { "type": [ "string", "null" ] },
          "ConfigurationName":  { "type": [ "string", "null" ] },
          "ChecksumAlgorithm":  { "enum": [ "SHA-256" ], "description": "Checksum algorithm used to generate checksum" }
        }
      } ],
      "uniqueItems": true
    }
  }
}
```

## 4. GetDscAction response (v2.0) — §3.8

```json
{
  "title": "GetDscAction response",
  "type": "object",
  "properties": {
    "NodeStatus": { "enum": [ "OK", "RETRY", "GetConfiguration", "UpdateMetaConfiguration" ], "required": "true" },
    "Details": {
      "type": "array",
      "required": false,
      "items": [ {
        "type": "object",
        "required": true,
        "properties": {
          "ConfigurationName": { "type": "string", "required": true },
          "Status":            { "enum": [ "OK", "RETRY", "GetConfiguration", "UpdateMetaConfiguration" ], "required": true }
        }
      } ]
    }
  }
}
```

## 5. SendReport request (v2.0) — §3.10

```json
{
  "title": "SendReport request schema",
  "type": "object",
  "properties": {
    "JobId":                 { "type": [ "string", "null" ], "required": "true" },
    "OperationType":         { "type": [ "string", "null" ] },
    "RefreshMode":           { "enum": [ "Push", "Pull" ] },
    "Status":                { "type": [ "string", "null" ] },
    "LCMVersion":            { "type": [ "string", "null" ] },
    "ReportFormatVersion":   { "type": [ "string", "null" ] },
    "ConfigurationVersion":  { "type": [ "string", "null" ] },
    "NodeName":              { "type": [ "string", "null" ] },
    "IpAddress":             { "type": [ "string", "null" ] },
    "StartTime":             { "type": [ "string", "null" ] },
    "EndTime":               { "type": [ "string", "null" ] },
    "RebootRequested":       { "enum": [ "True", "False" ] },
    "Errors":                { "type": [ "string", "null" ] },
    "StatusData":            { "type": [ "string", "null" ] },
    "AdditionalData": {
      "type": "array",
      "required": false,
      "items": [ {
        "type": "object",
        "required": true,
        "properties": {
          "Key":   { "type": "string", "required": true },
          "Value": { "type": "string", "required": true }
        }
      } ]
    }
  }
}
```

## 6. RegisterDscAgent request (v2) — §3.9

```json
{
  "title": "RegisterDscAgent request",
  "type": "object",
  "properties": {
    "AgentInformation": {
      "type": "object",
      "properties": {
        "LCMVersion": { "type": [ "string", "null" ] },
        "NodeName":   { "type": [ "string", "null" ] },
        "IPAddress":  { "type": [ "string", "null" ] }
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

## 7. RotateCertificate request (v2) — §3.12

```json
{
  "title": "RotateCertificate request",
  "type": "object",
  "properties": {
    "RotationInformation": {
      "type": "object",
      "properties": {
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
      }
    }
  }
}
```

---

## Synthèse des schémas par opération

| Opération | Schéma requête | Schéma réponse |
|---|---|---|
| GetAction (v1) | §1 ci-dessus | §2 ci-dessus |
| GetDscAction (v2) | §3 | §4 |
| SendReport (v2) | §5 | (vide — `ReportContent`) |
| RegisterDscAgent (v2) | §6 | (BLOB — `RegisterDscAgentContent`) |
| RotateCertificate (v2) | §7 | (vide) |

> **Remarque.** `GetConfiguration`, `GetModule` et `GetReports` **n'ont pas** de
> schéma JSON dans l'Appendix A : leur corps de réponse est un **BLOB**
> (`Configuration` / `ModuleData` / `ReportContent`), et leurs en-têtes portent le
> `Checksum`/`ChecksumAlgorithm`. Voir les fichiers d'opération correspondants.
