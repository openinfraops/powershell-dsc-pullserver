# CertificateRotation — §3.12 (Version 2)

> **Purpose.** The client **rotates** (replaces) its certificate by publishing its
> **new** certificate to the server. The server **MUST** rotate the certificate to
> the new certificate.
> The server **MAY** reject the rotation if it has not sent a
> `DSC-certificateRotation` header (`True`) in one of the previous responses
> (§2.2.2.8).

## 1. Summary

- **HTTP verb:** `POST`.
- **Resource:** `Nodes(AgentId={AgentId})/CertificateRotation`.
- **Content-Type:** `application/json`.
- **Schema:** `RotateCertificateRequest` (request) → no response body.
- **Status:** `201 Created`, `409 Conflict`, `404 NOT FOUND`.
- `AgentID = UUID ; [RFC4122]`.

## 2. Resource (URI)

```
Nodes(AgentId={AgentId})/CertificateRotation
```

- Description: « Rotate the client certificate to a new certificate as specified in
  the request. »
- Allowed verb: `POST` — « Rotate the client certificate to a new certificate as
  specified in the request. »

### Resource status codes

| Status Code | Reason Phrase | Description |
|---|---|---|
| 201 | Created | The rotation request was created. |
| 409 | Conflict | Certificate rotation is already in progress. |
| 404 | NOT FOUND | The resource is not found. |

## 3. Syntax (ABNF)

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

### Response status codes

| Status code | Description |
|---|---|
| 201 | Created |
| 400 | Bad request. |
| 404 | The resource is not found. |
| 409 | A conflict occurred. |

## 4. Headers

- **Request:** `Host`, `Accept`, `Content-Type`, `Content-Length` (REQ);
  `Connection`, `Expect` (OPT).
- **Response:** no body (the `DSC-certificateRotation` header is **not** emitted on
  this response, see §2.2.2.8).

## 5. Request body — `CertificateRotationRequest`

| Field | Description |
|---|---|
| **CertificateInformation** | Values of the **new** certificate: `FriendlyName`, `Issuer`, `NotAfter`, `NotBefore`, `Subject`, `PublicKey`, `Thumbprint`, `Version`. |
| **PublicKey** | Public key as `base64` of the raw public-key bytes, followed by `;` + the hash algorithm OID. |

### JSON schema (Appendix A) — `RotateCertificateRequest`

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

> **Spec note.** The Appendix A schema wraps the certificate under
> `RotationInformation.CertificateInformation`.

## 6. Response body

**None.** (no body in the response).

## 7. Processing rules (§3.12.5.1.1.3)

The server **MUST** rotate the client certificate to the new certificate
(§3.12.5.1.1.1). It **MAY** reject the request if it has not sent a
`DSC-certificateRotation` header in a previous response.

- **Abstract Data Model / Timers / Initialization / Higher-Layer Triggered Events /
  Timer Events / Other Local Events: `None.`**

## 8. Implementation notes (`go-dsc-pull`)

- **Added in this release.** The server implements
  `POST /PSDSCPullServer.svc/Nodes(AgentId='<agentId>')/CertificateRotation`.
- **Compatibility:** the handler reads `RotationInformation.CertificateInformation`
  first (the spec-correct wrapper), then falls back to a flat top-level
  `CertificateInformation` for backward compatibility with older clients. A
  missing `CertificateInformation` (at both locations) → `400 Bad Request`.
- **Response:** no body (§3.12.5.1.1.2 « Response Body: None »). Status **`201
  Created`** on success.
- **Status codes:** `201` created (no body) · `400` malformed/missing
  `CertificateInformation`/`Thumbprint` · `403` cert-to-node binding failed, mTLS
  disabled (fail-closed), or rotation not enabled/unsolicited (the spec §3.12
  allows the server to reject a rotation it did not solicit via
  `DSC-certificateRotation`) · `404` unknown node · `409` reserved for « rotation
  already in progress » — not currently produced.
- **State:** only `certificate_thumbprint`, `certificate_subject`,
  `certificate_issuer`, `certificate_notbefore`, `certificate_notafter`,
  `certificate_public_key`, `certificate_key_algorithm` and `force_cert_rotation`
  (reset to `0`) are updated; `state`, `registered_at`, `last_communication`,
  `has_error_last_report` and `deleted_at` stay intact. `needs_recompile` is
  preserved when the certificate is unchanged, and set to `1` when the
  thumbprint is actually **replaced**: the compiler encrypts the credentials in
  the MOF with the node's certificate, so the stale MOF must be recompiled with
  the new certificate.
- **Public key:** the `PublicKey` field is read and normalized to a PEM `PUBLIC KEY`
  + algorithm label (`RSA`/`ECDSA`/`Ed25519`). **Observed format (Windows LCM):**
  `<base64>;<algorithm-OID>` — the parser tries `x509.ParsePKIXPublicKey`
  (EC/Ed25519) then `x509.ParsePKCS1PublicKey` (RSA), ignoring the trailing `;OID`.
- **Emitting `DSC-certificateRotation`:** the server emits the header when the
  node's certificate is within the renewal window (DB settings
  `certificate_rotation_enabled`, `certificate_renewal_days`), or when the admin
  forces the rotation (`force_cert_rotation`). See
  [`../dscpull/protocol-implementation.md`](../dscpull/protocol-implementation.md#certificaterotation-post--§312).
