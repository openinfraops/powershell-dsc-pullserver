# DSC Security

This page describes how the DSC Pull Server authenticates clients and secures its endpoints. It covers the DSC node (LCM) authentication model, the client-certificate validation modes, the initial administrator account, and the recommended production setup.

---

## DSC Authentication Model

The DSC protocol (MS-DSCPM) does **not** authenticate requests with an application token (no `Bearer`/`Token` like the web API). Security relies on two distinct mechanisms:

1. **Registration** (`PUT /PSDSCPullServer.svc/{node}`): authenticated by the **registration key**. The node computes an HMAC-SHA256 signature of the request body (`x-ms-date` + hash) with this key. The server validates it in constant time. This key is configured in `dsc_pullserver.registrationKey`.

2. **Pull endpoints** (`GetDscAction`, `ConfigurationContent`, `SendReport`, `ModuleContent`): authenticated at the **transport layer** by a **client certificate** (mutual TLS). The server identifies the node by the **certificate thumbprint** and verifies it against the enrolled node in the `agents` table. No HTTP token is involved — adding one would break the DSC protocol.

### Per-node certificate binding

In addition to the global "known thumbprint" check, the pull endpoints **bind the presented certificate to the `agentId` in the request path** (`verifyNodeCertBinding`):

- `GetDscAction`, `SendReport` and `ConfigurationContent` reject the request (**HTTP 403**) when the certificate thumbprint presented by the client does **not** match the `certificate_thumbprint` stored for the `agentId` in the path. This stops a node from impersonating **another** enrolled agent using a certificate whose thumbprint is merely "known" to the server.
- `ConfigurationContent` additionally enforces that the requested configuration is **linked to that node** (an `agent_configurations` row for `agent_id` + `configuration_name`).

  > **Known limitation.** In the Microsoft protocol the node announces its configuration names when it registers, and the server follows them. An enrolled node that holds the registration key can therefore obtain a link to another configuration. Do not put plain-text secrets in a MOF; use encrypted credentials (see [Credential encryption](configuration-repo.md#credential-encryption-per-node-certificate)).
- The binding only applies when `enable_client_cert_validation` is `true`. The setting is `true` by default. When it is `false`, the deployment has explicitly opted out of mTLS identity: the binding check is skipped (no behavioral change), but the `ConfigurationContent` **configuration-to-node linkage** check is still enforced so that configuration MOFs cannot be pulled by name by an arbitrary caller.

---

## Client Certificate Validation

Controlled in `config.json` under `dsc_pullserver`:

- **`enable_client_cert_validation`**: when `true`, the DSC endpoint **always** requires a client certificate. Recommended for production.
- **`bypass_ca_validation`**: only controls the **CA/chain validation** of the presented certificate, **not** whether a certificate is required. A client certificate is always required when `enable_client_cert_validation` is `true`:

| `enable_client_cert_validation` | `bypass_ca_validation` | `ClientAuth` | Behaviour |
|---|---|---|---|
| `true` | `true` | `RequireAnyClientCert` | Any certificate accepted at the TLS layer. The node is identified **only** by its enrolled thumbprint (self-signed node certificates work). Classic DSC model. |
| `true` | `false` | `RequireAndVerifyClientCert` | The certificate chain/signature is additionally validated against the **OS system trust store**, **and** the enrolled thumbprint is checked. |
| `false` | *any* | `NoClientCert` | No client certificate is requested (only for testing/isolated networks). |

> **No `client_ca_file` field is needed.** With `RequireAndVerifyClientCert` and no `ClientCAs` configured, Go validates the client chain against the OS system trust store.

### HTTPS is required

A client certificate requires HTTPS. In pure HTTP mode (`enable_https: false`) no certificate is negotiated, so the pull endpoints are unauthenticated at the transport level — only use HTTP for testing or isolated networks.

> **Fail-closed:** if `enable_client_cert_validation` is `true` **and** `enable_https` is `false`, the server **refuses to start** (logs `ERROR [SECURITY]` and exits non-zero) instead of silently running with no mTLS. See [Fail-closed at startup](#fail-closed-at-startup).

---

## Node Certificate Lifecycle & Renewal

At registration the node sends `RegistrationInformation.CertificateInformation` (thumbprint, subject, issuer, `notBefore`/`notAfter`), which the server stores in the `agents` table. The middleware uses the **certificate thumbprint** to identify the node on subsequent pull requests. **Single source of truth:** when a certificate is presented at the TLS handshake, the server derives the stored identity (thumbprint, subject, issuer, `notBefore`/`notAfter`) from the **presented certificate** itself (so `thumbprint == sha1(certificate_der) == certificate_public_key`); the node-declared `CertificateInformation` is used only as a fallback when no certificate is presented (HTTP cleartext / validation disabled).

> **Public-key capture (informational).** The server also stores the node certificate's **public key** (PEM `PUBLIC KEY`) and its **key algorithm** (`RSA`/`ECDSA`/`Ed25519`) in `agents.certificate_public_key` / `certificate_key_algorithm` (both nullable). At registration this is read from the **presented mTLS client certificate** (`r.TLS.PeerCertificates[0].PublicKey`); at `CertificateRotation` it comes from the body's `CertificateInformation.PublicKey` (the **new** certificate). **Observed wire format:** the `PublicKey` field is `<base64>;<OID-algorithm>` (e.g. `MIIBCg…QIDAQAB;1.2.840.113549.1.1.1`), and for RSA the base64 part is a **PKCS#1 `RSAPublicKey`** (not a PKIX `SubjectPublicKeyInfo`); the parser handles both.

> **Per-node secret encryption (realized — via `certificate_der`).** The per-node secret feature is **implemented** using `agents.certificate_der`, the node certificate's full **DER** (base64), not `certificate_public_key` (which remains informational/captured but is **not** the encryption path). Because the private key of a node's mTLS certificate lives on the node, the compiler can encrypt a secret (the `[PSCredential]` embedded in the compiled MOF) with the node's **public** certificate and the node can decrypt it at apply time. The compiler receives the DER in the node context (`certificate_der`), writes a temporary `.cer`, and passes it as `CertificateFile` via `-ConfigurationData`. The credential is encrypted with a **certificate**, so DSC identifies the recipient by **issuer + serial** — which is why the full DER is stored rather than reconstructing a key from the SPKI. See [Configuration Repository](configuration-repo.md) and the `DSCConfigurationRepo` README. Note that **RSA** enables direct encryption, whereas **ECDSA** would require key agreement (ECDH).

There are **two** ways to renew a node certificate, both supported:

1. **Server-initiated rotation (recommended, MS-DSCPM `CertificateRotation`)**. When the DB setting `certificate_rotation_enabled` is `true`, the server adds the `DSC-certificateRotation: True` response header to node-scoped pull responses (`GetDscAction`, `ConfigurationContent`, `SendReport`) when the node's certificate is inside the configured renewal window (`certificate_renewal_days` days before `certificate_notafter`, or already expired). The LCM then sends `POST /PSDSCPullServer.svc/Nodes(AgentId='…')/CertificateRotation` with its **new** `CertificateInformation` **wrapped in `RotationInformation`** (`RotationInformation.CertificateInformation`, the spec « RotateCertificate request » envelope); the server stores it and answers **HTTP 201**, clearing `force_cert_rotation`. `state`, `registered_at`, `last_communication` and `has_error_last_report` are preserved; `needs_recompile` is preserved when the certificate is unchanged, and set to `1` when the thumbprint is actually **replaced** (the MOF is encrypted with the node's certificate, so it must be recompiled with the new one).

2. **Client-driven re-registration (classic)**. If the [re-registration policy](#re-registration-policy) accepts it, the node re-registers on the same endpoint (`PUT /PSDSCPullServer.svc/{node}`) with the same registration key. The server refreshes the stored certificate fields; the new thumbprint becomes the one checked by the middleware. `state`, `last_communication`, `has_error_last_report` and `registered_at` are preserved; `needs_recompile` is preserved when the certificate is unchanged, and set to `1` when the thumbprint is actually **replaced**. This works on both SQLite and MSSQL.

**The MOF follows the certificate (2.0.0-rc5).** The credentials of a MOF are encrypted for the certificate of its node. Once the certificate was replaced **and** the node has presented the new one, the server compiles its configuration again in the background, even when `compile_configuration_on_node_registration` is off. The compilation is not retried when it fails: the node stays marked `needs_recompile` until a manual recompile or a new commit. Without a configuration repository, publish the MOF again by hand. While its ring is closed, the node gets the version that it already runs, encrypted for its new certificate, and nothing newer (2.0.2, see [A new certificate while the ring is closed](configuration-repo.md#a-new-certificate-while-the-ring-is-closed)).

> **Windows LCM caveat (important).** On Windows, `CertificateRotation` is **not** supported on older releases (Product Behavior `<17>`: Windows 7 / Server 2008 R2 / 2012 / 8.1 / 2012 R2 / Windows 10). Where it **is** supported, the LCM still does **not** mint a fresh certificate by itself — it publishes the certificate it already has, so `CertificateRotation` mainly **syncs the node's current thumbprint to the server**. A real rollover is driven by the certificate lifecycle on the node (auto-enrolment / GPO / manual install) and is completed on the server by **re-registration** (`Set-DscLocalConfigurationManager -Path <LCMConfig>`). Treat `CertificateRotation` as "sync the thumbprint", not as a self-service renewal.

### When does rotation trigger?

The MS-DSCPM protocol has **no protocol-level timer** that forces a renewal: `DSC-certificateRotation` (§2.2.2.8) is a **`MAY`**, i.e. the server decides. In this implementation the server emits the header **opportunistically** on the next pull request of a node, based on the **database setting** `dsc_settings`:

| Setting | Default | Purpose |
|---|---|---|
| `certificate_rotation_enabled` | `0` (off) | Enables emitting `DSC-certificateRotation: True` to nodes whose certificate is inside the renewal window. **Opt-in**; when off the server behaves as before (classic re-registration only). |
| `certificate_renewal_days` | `30` | Renewal window: number of days before `certificate_notafter` at which the server starts asking the node to rotate. A **zero/negative** value disables the time-based trigger even if the feature is enabled. |

The renewal is therefore **"when the node's certificate expires within N days"**, evaluated from the stored `agents.certificate_notafter` (sent by the node at registration or during a previous rotation). The window is **adjustable at runtime** through the admin API (`GET`/`PUT /api/v1/dsc/settings`, admin-only) and is stored in the `dsc_settings` table — not in `config.json`. The `dsc_settings` table is created (with its columns) by the `0001_initial` migration, applied automatically at startup.

**Admin-forced renewal (ASAP).** An administrator can request that a **specific** node rotate its certificate on its **next** cycle, regardless of the renewal window and even when `certificate_rotation_enabled` is off. This sets `agents.force_cert_rotation` to `1`; `maybeSetCertificateRotationHeader` then emits `DSC-certificateRotation: True` unconditionally on that node's next pull. The flag is cleared automatically once the rotation succeeds (the `CertificateRotation` handler) or on re-registration. The admin API is `POST` / `DELETE /api/v1/agents/{id}/rotate-certificate` (admin-only), and the corresponding button is on the node detail page.

### CertificateRotation security model

The rotation endpoint authenticates with the node's **current (old) certificate** at the TLS layer: `verifyNodeCertBinding` requires the presented thumbprint to equal the one stored for the `agentId` in the path. The **new** `CertificateInformation` only travels in the request body. Consequently, an attacker cannot rotate a node's certificate unless they already hold the node's **current** private key — there is no hijack vector (you must already be the legitimate node to replace its certificate).

> **Refused when client-certificate validation is disabled.** The proof of possession above depends on mTLS node identity. When `enable_client_cert_validation` is `false`, `verifyNodeCertBinding` is skipped and the node identity cannot be established, so an unsolicited rotation would be an unauthenticated replacement of a node's certificate. The server therefore **refuses** (`403`) a node-initiated `CertificateRotation` when `enable_client_cert_validation` is `false` (fail-closed). The admin-initiated forced rotation (`agent.cert_rotation` / `force_cert_rotation`) is not affected — it only asks the node to renew, it does not itself replace the certificate.

> **Note on the middleware:** the DSC client-certificate middleware (main.go) exempts only the registration route (`PUT`) from the "known thumbprint" check. `CertificateRotation` is **not** exempt: the presented certificate must be a thumbprint already registered in the `agents` table. Since the client presents its current (registered) certificate, the request passes both the middleware and the per-node binding.

> **Audit.** Every accepted node-initiated rotation writes an `agent.certificate_rotation` audit entry (actor `node:<agent_id>`) with the before/after certificate thumbprint and the source IP. See [Audit](../Audit.md).

### When does the header NOT appear?

- When `certificate_rotation_enabled` is `false` (default) — **unless the node is force-flagged** (`agents.force_cert_rotation = 1`, i.e. an admin asked for an immediate renewal).
- When the node has no `certificate_notafter` stored.
- When the certificate expires more than `certificate_renewal_days` days from now — **unless the node is force-flagged** (an admin override solicits the rotation regardless of the window).
- On the `CertificateRotation` and registration responses themselves (the spec explicitly excludes them).
- On `ModuleContent`: this endpoint has no node identifier in its URL (`GET /PSDSCPullServer.svc/{module}/ModuleContent`), so the header is not emitted there even though the client certificate is present.

---

## Re-registration Policy

An **already-registered** `agent_id` can register again at the DSC registration endpoint (`PUT /PSDSCPullServer.svc/{node}`) with the registration key and replace the stored certificate thumbprint. This is how a node legitimately rolls its certificate — but it is also exactly how a leaked registration key lets an attacker **take over** an existing node's identity by presenting a different thumbprint (the enrolled thumbprint is the only identity anchor on the pull endpoints).

The re-registration policy decides whether this is accepted. A new node is **persistent** (`agents.persistent = 1`) by default, and this can be changed with the admin API `PUT /api/v1/agents/{id}/persistent` (admin-only). Every re-registration attempt of a persistent node is gated by the `dsc_settings.reregistration_mode` policy, `deny` by default.

An **ephemeral** (non-persistent) node is gated separately by `dsc_settings.ephemeral_reregistration_mode`, which defaults to `approval` on a new install: the new identity is recorded and takes effect once an admin approves it — see [Ephemeral (non-persistent) nodes](#ephemeral-non-persistent-nodes).

**Default for new nodes.** The `dsc_settings.default_persistent` setting (default `1`/`true`) makes a **newly registered** node persistent by default, so the operator does not have to pin each node individually. It is applied at the `RegisterHandler` insert (and the `TEMP-*` → real-ID migration). It only affects **new** nodes — existing nodes keep their current `persistent` value (override per node on the node page or via `PUT /api/v1/agents/{id}/persistent`). Because this makes new nodes persistent, it **tightens** the fleet by default; it does **not** retroactively change already-enrolled nodes.

> **Coupling with `reregistration_mode` (important).** With `default_persistent=true` and `reregistration_mode=deny` (the defaults), a newly registered **persistent** node's **second** registration with a **different** certificate thumbprint is **rejected** (`403`). This is the most secure posture, but it will block a node that legitimately rolls its certificate via re-registration (e.g. a classic Windows LCM rollover — see the "Windows LCM caveat" note in [Node Certificate Lifecycle & Renewal](#node-certificate-lifecycle--renewal)). To allow that while keeping identity protection, use `approval` or `window`: see [Renew the certificate of a persistent node](#renew-the-certificate-of-a-persistent-node). `proof` does not help here: like `deny`, it only accepts an unchanged thumbprint. Server-driven `CertificateRotation` is **not** affected — see [Node Certificate Lifecycle & Renewal](#node-certificate-lifecycle--renewal).

### Persistent name rule (regex)

In addition to the global `default_persistent` and the per-node override, an operator can set an optional **name rule** in `dsc_settings.persistent_name_regex`: a RE2 regex applied to `agents.node_name` that **marks** a matching node persistent. This lets you protect a **subset** of the fleet by name (e.g. `^prod-`) without pinning each node individually.

- **Applied at registration**: a **new** node whose name matches the rule is created persistent, in addition to the `default_persistent` default.
- **Existing nodes**: an admin applies the rule to current non-persistent nodes (dry-run preview then real apply) via `POST /api/v1/dsc/settings/persistent-rule/apply` (admin-only) — or from the **DSC Settings** page ("Preview matched nodes" / "Mark matching non-persistent nodes"). The operation is audited (`agent.persistent_rule_apply`).
- **Only tightens**: the rule never un-marks a node. Over-matching is the safe failure mode (it may gate a re-registration, which an admin can resolve via `window`/`approval`); a rule that fails to match simply leaves the node as-is. To exclude a specific node, adjust the regex so its name does not match.
- **Precedence**: the rule and `default_persistent` are combined (a node is persistent if **either** matches/enables it); this is strictly looser-or-equal than an explicit per-node unmark at registration time, but because it only ever *raises* `persistent`, it can re-mark a node that an admin had explicitly unmarked. Treat the rule as a hardener that wins over an individual unmark.
- **Threat model**: `node_name` is supplied by the node at registration, so a host can choose a name that avoids the rule. The rule is a convenience/defense-in-depth, **not** a security boundary — use it to reduce toil, not to enforce policy against a hostile node.
- **Matching is done in Go** with the `regexp` package (RE2, linear time): there is no SQL `REGEXP` operator portable across SQLite/MSSQL, and RE2 is immune to catastrophic backtracking (ReDoS).

### Where the policy applies

The gate runs in `RegisterHandler`, **before** the upsert, and reads the node's `persistent` flag and old thumbprint in its pre-modification state. It applies to an **existing** `agent_id` (found in `agents`) as follows:

- a **persistent** node (`agents.persistent = 1`) is gated by `reregistration_mode` (default `deny`);
- a **non-persistent** node (`agents.persistent = 0`) is gated by `ephemeral_reregistration_mode` (default `approval`).

The following are **never** gated (they pass through and behave as before):

- a **new** enrollment (first registration of an unknown `agent_id`) under a name that no live node holds;
- a **`TEMP-*` migration**: a new `agent_id` that registers under a pre-enrolled name that no active node has. An **existing** `agent_id` is always gated, whatever name it presents, also when it is in the trash;

An **existing** `agent_id` that registers with an **empty node name** is always refused, whatever the mode.

### One live node per name

A registration under the name of a live node (compared without case) claims the identity of that node, so it is gated by the policy of **that** node:

- a **new** `agent_id` replaces the node when the policy accepts it. Tags, ring, maintenance, configurations and the persistent flag are kept. This is how a reinstalled server comes back;
- an **existing** node that presents the name of another one is refused with `403`.

With the default `deny`, a reinstalled persistent server is refused until an administrator opens a window (`window` mode), uses `approval`, or moves the old node to the trash.

The name of an active node cannot be pre-enrolled (`409`, 2.0.2). To replace a machine, move its node to the trash, then pre-enrol the name. A pre-enrolment can still have the name of an active node: an older version accepted it, or the node was restored from the trash. It is then ignored when a machine registers, and the policy of the active node decides.

### A node in the trash that is pre-enrolled again

A machine keeps its `agent_id`. When its node is in the trash and its name is pre-enrolled again, for example by `terraform destroy` then `apply`, the setting `reenroll_trashed_nodes` decides (2.0.2, off by default, on the page DSC Settings):

- **off**: the registration is refused with `403`. Restore or purge the node, or turn the setting on;
- **on**: the node leaves the trash and starts again, with the tags of its new pre-enrolment only. Its former reports, tags and forced ring are deleted.

The re-registration policy still applies. With `deny`, `approval` or `proof`, only the certificate that the node had is accepted: nobody can approve a node of the trash. With `window`, it is refused. The registration is also refused when another active node has the name, or when the pre-enrolment is for another name than the one of the node.

Each refusal is audited (`agent.reregistration`), with its reason. Before 2.0.2, the server answered `200` and the node stayed in the trash.

A node in the trash that nobody pre-enrolled stays there.

### Modes

The modes below describe the behaviour at re-registration of a **persistent** node. The same modes are available for `ephemeral_reregistration_mode`, except that its default is `approval`.

| Mode | Default | Behaviour at re-registration of a persistent node |
|---|---|---|
| `deny` | ✅ | **Reject** with HTTP `403` — **unless** the re-registration keeps the **same certificate thumbprint** (same identity). That is not an identity change, so it is **accepted** (audited with `outcome=allowed_same_identity`). Any attempt with a **different** thumbprint is rejected (the takeover case). |
| `approval` | | **Record** the identity presented and answer `200`. The node keeps its **current** identity, and the new one is served nothing, until an admin approves. The **same certificate** is accepted at once, as in `deny`. |
| `proof` | | **Accept** only if the incoming certificate **thumbprint equals the stored one** (i.e. the node proves it still holds the same key). Any other thumbprint is rejected (`403`). |
| `window` | | **Accept** only if the admin has opened a re-registration window for the node (`agents.reregistration_window_until`, set via the admin API) and it has **not yet elapsed**. Otherwise reject (`403`), **even with the same certificate**. |
| `allow` | | **Accept** (audited). This is the most permissive mode; the server logs a `WARNING` at startup. |

> An **unknown or empty** `reregistration_mode` is treated as `deny` (fail-closed), so a database created before the re-registration policy keeps the safest behaviour. For `ephemeral_reregistration_mode`, it is treated as `approval`. When the state of the node cannot be read (database error), the registration is answered `500` and changes nothing.

> **Double registration with a report server.** A node whose LCM has both a `ConfigurationRepositoryWeb` and a `ReportServerWeb` pointing at the same pull server registers **twice** (`ConfigurationManager == reportserver`): once for the configuration repository and once for the report server. Both carry the same `agent_id` and the same certificate, so the second one is a **same-identity** re-registration, not an identity change. In `deny` mode this is what the `allowed_same_identity` branch accepts (same certificate thumbprint). Note: the two registrations are **not** distinguishable via `RegistrationMessageType` or the source IP (verified by a protocol trace — a real double registration carries the same `RegistrationMessageType` and the same IP), so the **only reliable identity signal is the certificate thumbprint**. `deny` therefore accepts **any** same-thumbprint re-registration (this also covers an LCM restart with an unchanged certificate); a re-registration presenting a **different** thumbprint is the takeover case and is rejected. See [Registration protocol & double registration](protocol-registration.md) for the protocol evidence.

### Ephemeral (non-persistent) nodes

The `dsc_settings.ephemeral_reregistration_mode` setting gates re-registration of **non-persistent** nodes (`agents.persistent = 0`). Its default is **`approval`** on a new install: the identity presented by a re-registering ephemeral node is recorded and takes effect once an admin approves it. Operators who want free re-registration can set it to `allow`, or lock ephemeral nodes down with `deny`, `proof` or `window`.

Every attempt is audited, in every mode, as for a persistent node.

### `approval` mode: nothing changes until approved

The identity presented (certificate, `agent_id`, requested configuration names, IP) is stored in `pending_reregistrations` and a security notification is raised. The node keeps working with its current certificate; the new certificate is not known to the server and is served nothing. A later request for the same node replaces the earlier one.

Approval is an **admin-only** action: `POST /api/v1/agents/{id}/approve-reregistration`. It gives the node the new identity, marks it `needs_recompile` and triggers a recompile. The console sends the thumbprint it displayed, and the server answers `409` if another certificate was presented since. Check the thumbprint and the IP before approving: anyone who holds the registration key can make a request.

A node that an earlier version left in state `pending_reregistration` (its certificate was replaced before approval) is served nothing, on every endpoint, until it is approved.

### Renew the certificate of a persistent node

With `deny`, the default, a persistent node that registers with a **new** certificate is refused. Before the certificates expire:

1. Set `reregistration_mode` to `approval`.
2. Renew the certificate on the node and run `Set-DscLocalConfigurationManager` again.
3. Check the thumbprint and the IP of the request on the node page, then approve it. The node is refused with its new certificate until then, and its configuration is compiled again afterwards.
4. Set the mode back to `deny` when every node is done.

![Renewal with the approval mode, between the administrator, the server and the node](../img/diagrams/certificate-renewal.png)

`window` also works, without a check of the thumbprint: open a window for the node, then renew. While the window is open, anyone who holds the registration key can take the identity of that node, so keep it short. In this mode a node without an open window cannot register again at all, even with the same certificate.

Try it on one test node first. If its configuration holds encrypted credentials, the new MOF is a new version for the gates: when the ring of the node is closed, the node waits for it.

### Administration

| Action | Endpoint | Purpose |
|---|---|---|
| Mark / unmark a node persistent | `PUT /api/v1/agents/{id}/persistent` (admin) | Sets `agents.persistent`. Unmarking also clears any open re-registration window. |
| Approve a pending re-registration | `POST /api/v1/agents/{id}/approve-reregistration` (admin) | Gives the node the identity it presented and re-serves its configuration. |
| Reject a pending re-registration | `POST /api/v1/agents/{id}/reject-reregistration` (admin) | Discards the request; the node keeps its identity. |
| Open a re-registration window | `POST /api/v1/agents/{id}/reregistration-window` (admin) | Sets `agents.reregistration_window_until` (`{"hours": N}` or `{"until": "RFC3339"}`), used by `window` mode. |
| Apply the persistent name rule | `POST /api/v1/dsc/settings/persistent-rule/apply` (admin) | Marks matching non-persistent nodes persistent (`{"dry_run": false}`), or previews the count (`{"dry_run": true}`). |

These actions are also exposed as **admin-only buttons**: the first three on the **node detail page** (`Make persistent` / `Make non-persistent` / `Open re-registration window` / `Approve re-registration`), together with the displayed persistent status. The global `default_persistent` setting and the `persistent_name_regex` rule (with its "Preview matched nodes" / "Mark matching non-persistent nodes" buttons) are edited on the admin **DSC Settings** page (see [Configuration](configuration.md#settings-stored-in-the-database-not-configjson)).

![DSC settings page for re-registration policy and certificate rotation](../img/dsc_console_dsc_settings.png)

### Audit

Every re-registration attempt subject to the policy is audited (action `agent.reregistration`, actor `node:<agent_id>`, target `agent`) with the old and new certificate thumbprint, the source IP, the mode and the outcome (`allowed` / `denied` / `pending` / `proof_ok` / `proof_failed` / `window_open` / `window_closed`). The admin actions above are audited with `agent.persistent`, `agent.approve_reregistration`, `agent.reject_reregistration` and `agent.reregistration_window` (actor = the admin's email).

---

## Initial Administrator Account

The server **never creates a default admin account** (the old `admin@localhost / password` is gone). To create the first administrator, run the binary in CLI mode **once**, locally:

```
DSC-Admin-Console.exe init-bootstrap-admin
```

- Reads `config.json` and initializes or migrates the database schema if needed. The schema is embedded in the executable; no `db/` directory is required.
- Creates `admin@localhost` (role `admin`, source `local`) **only if no user exists**.
- Generates a **cryptographically secure 30-character password** and prints it **once**.
- **Refuses** to run if any user already exists (no account overwrite).
- **Refuses to run when stdout is not a terminal.** The initial password is printed in clear text once; to avoid leaking it into a redirected file or a CI log, the command aborts unless stdout is a terminal (mutual `isatty` check). Do **not** run it with output redirected (`> file`) or in an automation pipeline.
- The server logs a `WARN` pointing to this command when no user is present.

Keep the printed password safe. The console asks for a new one at the first sign-in (2.0.3). Clear the terminal scrollback after reading it.

---

## Startup Security Warnings

The server validates a few security-sensitive settings at startup and logs a `WARN` when a protection is likely inactive or missing:

| Condition | WARN |
|---|---|
| DSC endpoint served over plain HTTP (`enable_https: false`) | `DSC Server is listening in HTTP (no TLS)` |
| Web UI / API served over plain HTTP (`web_ui.enable_https: false`) | Credentials and JWT tokens transit unencrypted. |
| No `shared_secret` (neither `web_ui.shared_secret` nor `dsc_pullserver.shared_secret`) | Web/API authentication will fail until a value is set. |
| `dsc_pullserver.registrationKey` empty | DSC nodes will not be able to register. |

Treat these warnings as errors in production. The defaults in the shipped `config.json` examples enable HTTPS; if you disable it, make sure you only do so on an isolated network.

### Fail-closed at startup

One combination is **refused at startup** (fail-closed): the server logs an `ERROR [SECURITY]` and **exits with a non-zero code** rather than starting with a protection that is not actually active.

| Condition | Behaviour |
|---|---|
| `enable_client_cert_validation: true` **and** `enable_https: false` | **Server refuses to start.** No client certificate is negotiated over plain HTTP, so the pull endpoints would **not** be protected by mutual TLS. The error message names both settings. |

To start the DSC pull endpoints with mutual TLS, set `enable_https: true` and provide `cert_file`/`key_file`, or if you explicitly want no mTLS, set `enable_client_cert_validation: false`.

---

## Login Brute-Force Protection

The `/api/v1/login` endpoint is protected by an **in-memory rate limiter** (no external dependency):

- One client IP may make **5 failed attempts on the same account** and **20 in all** within a **15-minute window**. The first limit blocks that account from that IP; the second blocks the IP.
- An **IPv6** client is counted by its `/64` network.
- A login request over 8 KiB is refused (HTTP 413), and a user name over 255 bytes too (HTTP 400). Neither is written to the audit log.
- Blocked attempts return **HTTP 429** with `Retry-After: 900` and `X-RateLimit-Limit: 5`.
- A **successful** login clears only the failures recorded from that IP **for the same account**. Failures on other accounts still count.
- Attempts being checked count against the limit, so simultaneous requests cannot exceed it.
- The window is rolling: after the oldest failure ages out, another attempt is possible.

> **Caveat:** the limiter is per-process and in-memory. Restarting the server resets the counters, and for a multi-instance deployment the limiter is per node.

> **Reverse proxy:** the limiter keys on the client IP. When the server is fronted by a reverse proxy, the `X-Forwarded-For` / `X-Real-IP` headers are only honored if the direct peer (`RemoteAddr`) is listed in `web_ui.trusted_proxies` (a list of IPs/CIDRs). If you do not configure `trusted_proxies`, the limiter uses the direct peer and all clients behind a proxy are collapsed into the proxy's IP: 20 failures from all of them together then block every login. Configure it with the exact address of each proxy (e.g. `"trusted_proxies": ["10.0.5.10", "10.0.5.11"]`) so each real client is tracked separately. Avoid a wide range: any machine in it could forge these headers, and a client whose own address is in it is counted as the proxy. The headers must carry bare addresses, without a port. **The proxy must write `X-Forwarded-For` itself**, by replacing it or by adding the address of the client to it: when it only sets `X-Real-IP`, it lets the `X-Forwarded-For` of the client through, and that one is read first. With nginx: `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`. Header spoofing from an untrusted peer is ignored, preventing brute-force bypass.

> **Outbound proxy of the users:** do **not** list the proxy that users go through to browse. It does not add these headers, and a user could then forge them. Its users share one address, so they share the limits above, which only apply to the e-mail and password form: SAML sign-ins, open sessions, API tokens and nodes are not affected. Let the browsers reach the console directly if each user must be counted separately.

> **Request body limits:** DSC endpoints (registration, `SendReport`, `GetDscAction`) and uploads (`modules/upload`, configuration MOF, SAML SP key/cert) are bounded server-side (`20 MiB` and `64 MiB` respectively) to prevent memory-exhaustion attacks.

---

## HTTP Security Headers

The web/API server (`webHandler`) and the DSC server (`dscHandler`) both append the following headers on **every** response, via the `internal/platform/middleware` package:

| Header | Value | Notes |
|---|---|---|
| `X-Content-Type-Options` | `nosniff` | Prevents the browser from MIME-sniffing a response into a different type (reduces some drive-by / upload-based attacks). |
| `X-Frame-Options` | `DENY` | Blocks the console from being framed inside another page (clickjacking). Also enforced by the CSP `frame-ancestors 'none'`. |
| `Content-Security-Policy` | (see below) | Restricts the origins/behaviours the console may use. |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` | **Only emitted when the client-facing scheme is HTTPS.** |

### Content-Security-Policy

The policy is deliberately **minimal** so the admin console keeps working as-is. The console loads its client-side libraries locally under `/web/vendor/` (same origin) and every page script is an external file, so no external origin is whitelisted and `script-src` is `'self'` only. The policy restricts external script origins, `object-src`, `base-uri`, `form-action`, `connect-src` and `frame-ancestors`:

```
default-src 'self';
script-src 'self';
style-src 'self' 'unsafe-inline';
font-src 'self' data:;
img-src 'self' data:;
connect-src 'self';
frame-ancestors 'none';
base-uri 'self';
form-action 'self';
object-src 'none'
```

> **`style-src 'unsafe-inline'` caveat.** `script-src` is `'self'` only: the front-end has no inline `<script>` blocks or inline `onclick`/`javascript:` handlers (a few templates used to carry them; they were moved to external JavaScript files embedded in the binary (`internal/assets/web/*.js`)). `style-src` keeps `'unsafe-inline'` because the templates and JavaScript set inline `style` attributes — removing it would require refactoring those inline styles, a separate follow-up. The policy still restricts `object-src`, `base-uri`, `form-action`, `connect-src`, `frame-ancestors`, and enforces `'self'` as the default.

### HSTS and load balancers

HSTS is only honoured by browsers when the response was received over **HTTPS**, so it is emitted **only when the client-facing scheme is HTTPS**. Two cases count:

1. **Direct TLS**: the connection to the server is TLS (`r.TLS != nil`).
2. **TLS terminated at a trusted proxy / load balancer**: the direct peer (`RemoteAddr`) is listed in `web_ui.trusted_proxies` and forwarded `X-Forwarded-Proto: https`.

`X-Forwarded-Proto` is **only** trusted when the direct peer is a trusted proxy; otherwise the header is ignored (anti-spoofing), so an external client cannot force HSTS over plain HTTP.

> **If you deploy behind a load balancer that terminates TLS, add its IP/CIDR to `web_ui.trusted_proxies`** (in `config.json`). Otherwise the server receives plain HTTP from the LB, `r.TLS` is nil, and HSTS is **not** emitted. Alternatively, set the HSTS header at the load balancer / proxy itself.

---

## Threat Model

This section records the **trust assumptions** the server makes and the scenarios that matter, so an operator can reason about the residual risk. It complements the hardening guidance above.

### Trust anchors

| Trust anchor | What it protects | What breaks it |
|---|---|---|
| Registered node **certificate thumbprint** (`agents.certificate_thumbprint`) | Node identity on the pull endpoints (mTLS binding) | The node's private key is compromised, or the thumbprint is overwritten via re-registration with the registration key. |
| **Registration key** (`dsc_pullserver.registrationKey`) | Bootstrap enrollment / re-registration | Key leak or reuse: any holder can enroll or re-register a node. Mitigated for **persistent** nodes by the re-registration policy (`dsc_settings.reregistration_mode`) and for **ephemeral** nodes by `ephemeral_reregistration_mode`; see [Re-registration policy](#re-registration-policy). |
| Server **TLS key/cert** | Transport confidentiality & authenticity of the DSC/web endpoints | Private key compromise, or `enable_https: false`. |
| OS **system trust store** (when `bypass_ca_validation: false`) | Chain/signature validation of node certificates | Trust store poisoned, or a bad CA issues a node certificate. |
| Web/API **`shared_secret`** (JWT signing) | Web/API session tokens | Leak, or a weak/placeholder value. |

### Identity certificate vs encryption certificate

In the registration-key model the **LCM mints its own identity certificate** — there is no CA-issued node certificate. The same key pair therefore serves **both node identity (mTLS)** and, by design of the per-node secret-encryption feature, the **per-node secret-encryption key** (the compiler encrypts the `[PSCredential]` in the MOF with this certificate).

**Consequence: one key pair does double duty.** If a node's private key is compromised, an attacker can both (a) impersonate that node on the pull endpoints and (b) decrypt anything encrypted to that node's public key. There is **no separation of duties** between "prove identity" and "read encrypted secrets". This is a deliberate limitation of a single certificate per node; if you need to isolate duties, issue the node a **separate** encryption key.

### Effect of a compromised node

If a node is compromised (its certificate private key is stolen), the attacker can, **for that node only**:

- present the node certificate to authenticate on the pull endpoints;
- pull the configurations **linked to that node** (`agent_configurations`), which may embed secrets. With the registration key too, it can link itself to another configuration (see [Per-node certificate binding](#per-node-certificate-binding));
- trigger a certificate rotation (rotation requires proof of possession of the **current** key);
- read any current/future secrets encrypted to the node's public key.

The compromise is **contained to that node**: the per-node thumbprint binding prevents impersonating **another** node, and the configuration-to-node linkage prevents pulling an arbitrary MOF **by name**. Without the registration key, compromising one node does **not** expose other nodes' configurations or secrets.

### Deployment-ring membership: the node name is not a security boundary (R3)

A deployment ring is a **serving** boundary, not an identity boundary. Because a node **declares its own `node_name`** at registration, a membership rule that matched on the name **alone** would let a node place itself in whatever ring it chose (e.g. skip a canary and jump straight to wide/prod). The server therefore:

- **Rejects name-only rules** (`match_on=name`). A rule must match on a `tag` (`match_on=tag`) or on a tag **and** a name regex (`match_on=both`). The node **cannot self-tag** — tags are set only by an admin, via pre-enrollment, or by token/policy rules — so the tag is the trustable part of the rule. A name regex may only ever **narrow** a tag-based rule, never allocate membership on its own. Legacy `name` rules are migrated to `both` (the regex is kept) but are **inert** until an admin adds a matching tag, so they grant nothing.
- **Quarantines untagged nodes** (`agents.quarantined`): a freshly-enrolled node has no tag, so it is placed in the built-in **Quarantine** ring at registration and is **never served** a configuration (the pull answers `OK` with no MOF). It leaves quarantine only when an admin adds a tag that matches a rule, or **forces** it into a ring — and a force requires a non-empty justification (`agent_group_assignments.reason`), which is audited. The rollout master switch does **not** bypass quarantine: quarantine is a membership/serving policy, not a rollout-gate policy. **The "never served" guarantee is enforced on every content endpoint**, not only `GetDscAction`: `ConfigurationContent` rejects a quarantined node with `403`, and also rejects a node whose deployment ring's rollout gate is closed (a gated/frozen/paused ring cannot be bypassed by fetching the MOF URL directly).
- Keeps the built-in **Orphaned** ring (id `0`) for a node that **is** tagged but matches no rule: it is served **last**, after every real gated ring.

Residual (intentional) risk: an admin who tags a node is explicitly making a membership decision; a compromised (or malicious) node **cannot** change its own ring because it cannot set its own tags and cannot satisfy a name-only rule.

**Known limitation (R16, point 3) — pre-enrollment and identity merge keep tags.** A node that was **pre-enrolled by name** (`POST /api/v1/agents/preenroll`, which can supply tags) or that **merges** an ephemeral identity into a persistent one is **not** re-quarantined at registration: `register.go` skips quarantine when `!isNewNode` (pre-enrolled) or when an identity merge occurred, so the existing tags (and therefore the deployment-ring membership) are **kept**. Consequently an operator's **registration key** combined with a **pre-enrolled `node_name`** is enough to register a node that **inherits the pre-enrolled tags and ring** — this is a node-identity/ownership gap, not a privilege escalation (the node is limited to the ring it was pre-staged into). It is tracked as a known limitation; a per-node enrollment key (planned for a future release) removes this shortcut. Until then, treat pre-enrollment as an admin-staged identity: only pre-enroll names you expect to register, and limit the registration key's blast radius.

**Two distinct notions: release order vs matching priority.** Do not confuse them.
*Release order* is the dependency graph — it decides **when** a ring opens (see
[Progressive rollout](../APIv1.md#progressive-rollout)): a ring is released
only once each ring it depends on has both validated and opened. *Matching
priority* is different — it decides **which** ring a node lands in when several
rules match: the rule with the lowest `position`, then the lowest rule `priority`,
then the lowest rule `id` (in `ruleMatchingGroup`). A node belongs to exactly one
effective ring. `GET /api/v1/groups/overlaps` (admin) lists rings whose matching
priority can overlap, flagging a ring whose winner is upstream of another matched
ring (`group_overlap.high`).

**The observation window is resolved by the rollout monitor.** `observation_minutes`
is checked by the `rollout_monitor` scheduler task, which runs on the scheduler
interval (default ~1 minute), not synchronously on every pull. A ring stays
closed until it has been observed (validated at `promotion_percent`) for at least
its configured window; a forced-open gate (version-scoped) short-circuits the
window.

### `bypass_ca_validation: true`

With `bypass_ca_validation: true`, the TLS layer accepts **any** client certificate (`RequireAnyClientCert`): the certificate's signature/chain is **not** validated against a CA. Node identity then rests **only** on the enrolled thumbprint.

Residual risk: a certificate can be presented by anyone who can supply a matching thumbprint (i.e. who holds the enrolled private key or copies the certificate), and **no CA revocation** (CRL/OCSP) ever applies. If a node certificate leaks, `bypass_ca_validation: false` adds the ability to revoke it at the CA. Keep `false` when node certificates come from a trusted authority; keep `true` only for the classic self-signed model where the thumbprint is the sole anchor.

### In-memory rate limiter

The `/api/v1/login` brute-force limiter is **in-memory and per-process**:

- a **restart** resets the failure counters;
- a **multi-instance** deployment gives a per-node limit, so an attacker can spread attempts across instances;
- there is **no shared, durable** defence across restarts or instances.

Mitigation: front the server with a reverse proxy / WAF that provides a shared rate limit, or accept the per-process limit for a single-instance deployment. Configure `web_ui.trusted_proxies` so the limiter keys on the real client IP rather than the proxy.

### SQLite single instance

SQLite is a **single-file, single-writer** database. Only **one server instance** should use a given SQLite database at a time:

- writing from multiple processes/instances against the same SQLite file causes lock contention (`SQLITE_BUSY`) and risks corruption;
- the scheduler assumes a single writer, so concurrent instances would double-run scheduled tasks.

For **multi-instance / high-availability** deployments use the **MSSQL** driver (the other supported backend). SQLite is appropriate for a single-instance, single-host deployment.

---

## Security Notes & Recommendations

- Always use **HTTPS** in production (both the DSC endpoint and the web UI).
- Enable `enable_client_cert_validation` and, when node certificates can be issued by a trusted authority, set `bypass_ca_validation: false`.
- Treat the **registration key** (`registrationKey`) as a secret and rotate it carefully (re-registration is required on change).
- Restrict admin access and review the [logs](../logging.md) regularly.
- Rotate the SAML SP key/cert and the JWT `shared_secret` periodically.
- Protect and rotate the **secret-encryption certificate** used for `[Encrypted]` configuration values (rotation invalidates existing values, which must be re-encrypted). Keep the private key in `Cert:\LocalMachine\My`.
- Keep the database connection and schema up to date (see the [Database Schema](../DatabaseSchema.md) reference).

### Secret-encryption certificate (`[Encrypted]` configuration values)

Sensitive values inside a configuration PSD1 manifest can be committed to git as `[Encrypted]<CMS blob>` instead of plaintext, protected by a dedicated public certificate. Only the pull server holds the private key, so only it can decrypt these values during compilation.

**Generating the certificate.** Use the `init-secret-key` subcommand on the pull server:

```sh
.\DSC-Admin-Console.exe init-secret-key
```

It generates a self-signed **RSA** certificate (`CN=dsc-secret-encryption`, Document Encryption EKU `1.3.6.1.4.1.311.80.1`), installs the **private key** in `Cert:\LocalMachine\My`, exports the **public** `.cer`, and prints the two values to add under `dsc_pullserver` in `config.json`:

- `secret_certificate_file` — path of the exported **public** `.cer`.
- `secret_certificate_thumbprint` — SHA1 thumbprint of the installed certificate.

The private key is **never** placed on the command line. The compiler (`Compile-Configurations.ps1`) resolves the certificate from the thumbprint (`DSC_SECRET_CERT_THUMBPRINT`) or from the public certificate passed via `-PublicKeyPath`, and decrypts `[Encrypted]` values with `Unprotect-CmsMessage`.

**Who can read the private key.** `init-secret-key` runs as an administrator, so only the administrators and `SYSTEM` can use the key. A server that runs with another account cannot decrypt the values: the compilation fails with "Keyset does not exist" ("Le jeu de clés n'existe pas"). Give this account a read access: open `certlm.msc`, *Personal* > *Certificates*, right-click `dsc-secret-encryption` > *All Tasks* > *Manage Private Keys*, then add the account with **Read** only. Do it again after each `init-secret-key`.

**Encrypting a value.** Encrypt a secret with the public certificate and paste the resulting `[Encrypted]<...>` blob into the PSD1 (stored in git):

```sh
Convert-DSCPassword -Value 'Secret123' -PublicKeyPath '.\dsc-secret-encryption.cer'
```

**Rotation.** Regenerating the certificate **invalidates** every existing `[Encrypted]` value (they were encrypted with the previous public key); they must be re-encrypted with the new certificate before the next compilation. If an `[Encrypted]` value is found but no matching certificate is available, compilation fails with an error pointing at `init-secret-key`.

### Monitoring endpoints

The web/API server exposes `GET /health` (unauthenticated) and `GET /metrics` (Prometheus text). The `/health` endpoint is intentionally public so load balancers and health checks can probe the process; it exposes **no node names or secrets** (only `status`, `version`, DB reachability and worker liveness). `/metrics` requires a token (else `401`): `web_ui.metrics_token` as `Authorization: Bearer <token>`, or the API token of an active user as `Authorization: Token <token>`. The second one works even when `metrics_token` is empty. The `?token=<token>` query form is not accepted because it leaks the credential into access and proxy logs. The metrics stream also never exposes node names or secrets. When exposing `/metrics` to a scraper over an untrusted network, always serve it over HTTPS and use a strong, random `metrics_token`.

> **401/403 counters.** The `dsc_http_responses_total{code="401"}` / `403` counters count authentication/authorization failures across both the web and DSC servers. A sudden spike on a previously clean endpoint is a useful brute-force / misconfiguration signal. Note that `/metrics` itself counts its own failed token attempts in the `401` counter, which is intended.
