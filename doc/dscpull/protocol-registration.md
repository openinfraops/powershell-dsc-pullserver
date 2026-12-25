# DSC Registration Protocol & Double Registration

This page explains the **MS-DSCPM** registration behaviour that matters for the
re-registration policy ([Security](security.md#re-registration-policy)) and why a
node whose LCM has **both** a `ConfigurationRepositoryWeb` and a `ReportServerWeb`
can legitimately "register twice". It records the protocol evidence used to
decide how the re-registration policy distinguishes a legitimate same-node
registration from an identity takeover.

The reference specification is the official [MS-DSCPM] document (rev. 10.0,
2024-04-23), published by Microsoft at
<https://learn.microsoft.com/openspecs/windows_protocols/ms-dscpm/>. The
[MS-DSCPM Appendix A: Full JSON Schema](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dscpm/4cd205ec-5b1c-426e-8176-d5e02a91106b)
is part of the same published reference.

---

## Registration endpoint routing

All DSC operations share the single `PSDSCPullServer.svc` service root. The
registration-relevant routes are (`internal/routes/dsc_routes.go`):

| Method | Path | Handler | MS-DSCPM operation | Notes |
|---|---|---|---|---|
| `PUT` | `/PSDSCPullServer.svc/{node}` | `RegisterHandler` | **RegisterDscAgent** (§3.9) | Enrollment **and** re-registration |
| `POST` | `/PSDSCPullServer.svc/{node}/SendReport` | `SendReportHandler` | **SendReport** (§3.10) | Report-server path — **separate** from registration |
| `POST` | `/PSDSCPullServer.svc/{node}/CertificateRotation` | `CertificateRotationHandler` | **CertificateRotation** (§3.12) | Server-initiated rotation |

> The `ReportServerWeb` endpoint of a node's LCM sends **SendReport** messages,
> which the server handles **without** going through `RegisterHandler` or the
> re-registration policy. The "double registration" is therefore **two**
> `PUT RegisterDscAgent` calls — one for the configuration repository, one for
> the report server — both hitting `RegisterHandler`.

---

## RegisterDscAgent message

Per the MS-DSCPM **Appendix A: Full JSON Schema**, the `RegisterDscAgent` request
is:

```json
{
    "title": "RegisterDscAgent request",
    "type": "object",
    "properties": {
        "AgentInformation": {
            "type": "object",
            "properties": {
                "LCMVersion":  { "type": [ "string", "null" ] },
                "NodeName":     { "type": [ "string", "null" ] },
                "IPAddress":    { "type": [ "string", "null" ] }
            }
        },
        "RegistrationInformation": {
            "type": "object",
            "properties": {
                "RegistrationMessageType": { "type": [ "string", "null" ] },
                "CertificateInformation":  {
                    "type": "object",
                    "properties": {
                        "Thumbprint": { "type": [ "string", "null" ] },
                        "Subject":    { "type": [ "string", "null" ] },
                        "Issuer":     { "type": [ "string", "null" ] },
                        "NotBefore":  { "type": [ "string", "null" ] },
                        "NotAfter":   { "type": [ "string", "null" ] },
                        "PublicKey":  { "type": [ "string", "null" ] },
                        "FriendlyName": { "type": [ "string", "null" ] },
                        "Version":      { "type": [ "integer", "null" ] }
                    }
                }
            }
        },
        "ConfigurationNames": { "type": [ "string", "null" ] }
    }
}
```

---

## What the spec does NOT provide

### `RegistrationMessageType` is a free-form string, not an enum

`RegistrationMessageType` is declared as `"type": ["string", "null"]`. It is
**not** an enum and the schema **does not** tie its value to the target
repository. In practice a node reports values reflecting the registration
lifecycle (e.g. `Initial` on first registration, `Renewal` on re-registration),
independent of whether the message targets the configuration repository or the
report server.

> **Consequence.** A node registering twice (config-repo **and** report-server)
> sends the **same** `RegistrationMessageType` in both calls. This field cannot
> be used to identify the report-server registration.

### No field identifies the target repository

The `RegisterDscAgent` message is **structurally identical** whether it targets
the `ConfigurationRepositoryWeb` or the `ReportServerWeb`: same endpoint
(`PUT /PSDSCPullServer.svc/{node}`), same body shape, and no field/header that
names the target repository. The server therefore **cannot attribute a given
registration to one repository or the other**.

### Source IP is not a protocol identity signal

The spec does not use the source IP as an identity or authorization signal. In a
double registration both calls originate from the **same node**, hence the **same
source IP**, so IP does not help distinguish them either. Treating IP as an
authorization factor is a security anti-pattern (NAT, DHCP lease rotation,
shared/reused addresses, IPv6 privacy addressing).

---

## Verified by protocol trace

A real double registration was reproduced (two signed `PUT RegisterDscAgent`
calls with the same `agent_id` and the same certificate) and captured through the
`[REREG][OBS]` / `[REREG][DECISION]` observability log:

```
[REREG][OBS]     node_name=trace-node-01 agent_id=trace-agent-001 ip=127.0.0.1
                 registration_type="Initial" thumbprint=aabb…ccdd is_new_node=true
[REREG][OBS]     node_name=trace-node-01 agent_id=trace-agent-001 ip=127.0.0.1
                 registration_type="Initial" thumbprint=aabb…ccdd is_new_node=false
[REREG][DECISION] mode=deny outcome=allowed_same_identity
                 certificate_thumbprint "aabb…ccdd" -> "aabb…ccdd"
                 registration_type "Initial" -> "Initial"
                 ip=127.0.0.1 persistent=true
```

The two calls carry the **same** `RegistrationMessageType` (`Initial` → `Initial`)
and the **same** source IP. Only the `certificate_thumbprint` remains a reliable
identity anchor: it is **identical** between the two registrations (same node,
same identity), which is exactly what distinguishes "the same node re-registering"
from "an attacker presenting a different certificate".

---

## Conclusion: the certificate thumbprint is the identity signal

Because the protocol offers no repository-distinguishing field and the source IP
is not a reliable identity signal, the re-registration policy keys on the **only**
trustworthy identity signal: the **certificate thumbprint** (`agents.certificate_thumbprint`).

- A re-registration presenting the **same** thumbprint is the **same identity**
  (the companion `ReportServerWeb` registration, an LCM restart, a certificate
  re-registration with the same key). It is **not** a takeover, so `deny` accepts
  it (audited with `outcome=allowed_same_identity`).
- A re-registration presenting a **different** thumbprint is an identity change
  (the takeover case). `deny` rejects it with HTTP `403`.

See [Re-registration policy](security.md#re-registration-policy) for the mode
matrix and [registration.md](registration.md) for the node-side LCM setup.
