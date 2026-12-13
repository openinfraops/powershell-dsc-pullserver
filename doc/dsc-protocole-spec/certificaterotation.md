# CertificateRotation — §3.12 (Version 2)

> **Objet.** Le client **pivote** (remplace) son certificat en publiant son
> **nouveau** certificat auprès du serveur. Le serveur **MUST** faire tourner le
> certificat avec le nouveau certificat.
> Le serveur **PEUT** (MAY) rejeter la rotation s'il n'a pas envoyé d'en-tête
> `DSC-certificateRotation` (`True`) dans une des réponses précédentes (§2.2.2.8).

## 1. Résumé

- **Verbe HTTP :** `POST`.
- **Ressource :** `Nodes(AgentId={AgentId})/CertificateRotation`.
- **Content-Type :** `application/json`.
- **Schéma :** `RotateCertificateRequest` (requête) → pas de corps de réponse.
- **Statuts :** `201 Created`, `409 Conflict`, `404 NOT FOUND`.
- `AgentID = UUID ; [RFC4122]`.

## 2. Ressource (URI)

```
Nodes(AgentId={AgentId})/CertificateRotation
```

- Description : « Rotate the client certificate to a new certificate as specified in
  the request. »
- Verbe autorisé : `POST` — « Rotate the client certificate to a new certificate as
  specified in the request. »

### Codes de statut (ressource)

| Status Code | Reason Phrase | Description |
|---|---|---|
| 201 | Created | The rotation request was created. |
| 409 | Conflict | Certificate rotation is already in progress. |
| 404 | NOT FOUND | The resource is not found. |

## 3. Syntaxe (ABNF)

```
DSC-CertificateRotation-Request  =  DSC-CertificateRotation-Req-Line DSC-CertificateRotationSetReq-Headers
DSC-CertificateRotation-Req-Line   = "POST" SP Request-URI SP HTTP-Version CRLF
DSC-CertificateRotation-URI-End = "Nodes(Agentid=" SQUOTE AgentID SQUOTE RBRACKET FSLASH "CertificateRotation"
SQUOTE = %x27 ; '
RBRACKET = %x29 ; )
FSLASH = %x2F ; /
AgentID = UUID ; [RFC4122]

DSC-CertificateRotationSetReq-Header-REQ    = Host / Accept / ContentType / Content-Length
DSC-CertificateRotationSetReq-Header-OPT    = Connection / Expect
DSC-CertificateRotation-Body = CertificateRotationRequest ; §3.12.5.1.1.1
```

### Codes de statut (réponse)

| Status code | Description |
|---|---|
| 201 | Created |
| 400 | Bad request. |
| 404 | The resource is not found. |
| 409 | A conflict occurred. |

## 4. En-têtes

- **Requête** : `Host`, `Accept`, `Content-Type`, `Content-Length` (REQ) ;
  `Connection`, `Expect` (OPT).
- **Réponse** : (pas de corps ; l'en-tête `DSC-certificateRotation` n'est **pas**
  émis sur cette réponse, cf. §2.2.2.8).

## 5. Corps de requête — `CertificateRotationRequest`

| Champ | Description |
|---|---|
| **CertificateInformation** | Valeurs du **nouveau** certificat : `FriendlyName`, `Issuer`, `NotAfter`, `NotBefore`, `Subject`, `PublicKey`, `Thumbprint`, `Version`. |
| **PublicKey** | Clé publique au format `base64` des octets bruts de la clé publique, suivi de `;` + OID de l'algorithme de hachage. |

### Schéma JSON (Appendix A) — `RotateCertificateRequest`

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

> **Note spec.** Le schéma de l'Appendix A enveloppe le certificat sous
> `RotationInformation.CertificateInformation`.

## 6. Corps de réponse

**None.** (aucun corps dans la réponse).

## 7. Règles de traitement (§3.12.5.1.1.3)

Le serveur **MUST** faire tourner le certificat client avec le nouveau certificat
(§3.12.5.1.1.1). Il **PEUT** rejeter (`MAY`) la requête s'il n'a pas envoyé
d'en-tête `DSC-certificateRotation` dans une réponse précédente.

- **Abstract Data Model / Timers / Initialization / Higher-Layer Triggered Events /
  Timer Events / Other Local Events : `None.`**

## 8. Notes de mise en œuvre (`go-dsc-pull`)

- **Ajouté dans cette release.** Le serveur implémente
  `POST /PSDSCPullServer.svc/Nodes(AgentId='<agentId>')/CertificateRotation`.
- **Compatibilité :** le handler lit `RotationInformation.CertificateInformation`
  d'abord (l'enveloppe spec-correcte), puis retombe sur un `CertificateInformation`
  plat top-level pour la rétrocompatibilité avec d'anciens clients. Un
  `CertificateInformation` manquant (aux deux emplacements) → `400 Bad Request`.
- **Réponse :** pas de corps (§3.12.5.1.1.2). Statut **`201 Created`** en cas de
  succès.
- **Statuts :** `201` created · `400` malformé/manquant `CertificateInformation`/
  `Thumbprint` · `403` liaison cert-nœud échouée, mTLS désactivé (fail-closed) ·
  `404` nœud inconnu · `403` rotation non activée / non sollicitée (le spec §3.12
  autorise le serveur à rejeter une rotation qu'il n'a pas sollicitée via
  `DSC-certificateRotation`) · `409` réservé à « rotation déjà en cours », non utilisé.
- **État préservé :** seuls `certificate_thumbprint`, `certificate_subject`,
  `certificate_issuer`, `certificate_notbefore`, `certificate_notafter`,
  `certificate_public_key`, `certificate_key_algorithm` et `force_cert_rotation`
  (remis à `0`) sont mis à jour ; `state`, `registered_at`, `last_communication`,
  `has_error_last_report`, `needs_recompile` et `deleted_at` restent intacts.
- **Clé publique :** le champ `PublicKey` est lu et normalisé en PEM `PUBLIC KEY` +
  libellé d'algorithme (`RSA`/`ECDSA`/`Ed25519`). **Format observé (LCM Windows) :**
  `<base64>;<OID-algorithme>` — le parseur essaie `x509.ParsePKIXPublicKey`
  (EC/Ed25519) puis `x509.ParsePKCS1PublicKey` (RSA), en ignorant le `;OID`
  final.
- **Émission de `DSC-certificateRotation` :** le serveur émet l'en-tête quand le
  certificat du nœud est dans la fenêtre de renouvellement (réglage DB
  `certificate_rotation_enabled`, `certificate_renewal_days`), ou quand l'admin
  force la rotation (`force_cert_rotation`). Voir
  [`../dscpull/protocol-implementation.md`](../dscpull/protocol-implementation.md#certificaterotation-post--§312).
