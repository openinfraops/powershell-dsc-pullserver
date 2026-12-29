# SAML Integration Reference

This page documents the SAML authentication integration for the DSC Pull Server. It explains configuration, user/group mapping, endpoints, and troubleshooting for SAML-based Single Sign-On (SSO).

---

## Overview

SAML (Security Assertion Markup Language) enables Single Sign-On (SSO) with external Identity Providers (IdP) such as Azure AD, ADFS, or other SAML-compliant services. The DSC Pull Server can act as a SAML Service Provider (SP).

---

## Configuration

SAML settings are defined in `config.json` under the `saml` section:

```json
"saml": {
  "enabled": true,
  "entity_id": "https://dsc-dev.local",
  "idp_metadata_url": "https://login.microsoftonline.com/.../FederationMetadata.xml",
  "sp_key_file": "sp.key",
  "sp_cert_file": "sp.crt.pem",
  "user_mapping": {
    "email": "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
    "sn": "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname",
    "givenName": "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname",
    "subject": "http://schemas.microsoft.com/identity/claims/objectidentifier"
  },
  "group_mapping": {
    "attribute": "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
    "admin_value": "e25f7f74-df75-448f-9685-71fd21d35f07",
    "user_value": "b79fbf4d-3ef9-4689-8143-76b194e85509"
  }
}
```

- **enabled**: Enable/disable SAML authentication.
- **entity_id**: The SP Entity ID (must match IdP configuration).
- **idp_metadata_url**: URL to the IdP metadata XML.
- **idp_metadata_mode** (optional, 2.0.1): `hybrid`, `online` or `offline`. See [Metadata of the IdP](#metadata-of-the-idp).
- **idp_metadata_file** (optional): path of the metadata file on the server, for the offline mode.
- **idp_metadata_max_age_days** (optional, `0` by default: no limit): number of days during which the local copy of the metadata can be used, in the hybrid mode.
- **sp_key_file**: Path to the SP private key. Optional since 2.0.1, with `sp_cert_file`: without both, the IdP cannot encrypt its answers.
- **sp_cert_file**: Path to the SP certificate.
- **user_mapping**: Maps SAML attributes to user fields.
  - `subject` (**recommended**): the SAML attribute value used as the immutable federated identity. Set it to a stable claim (e.g. Azure `objectidentifier`) when the IdP issues a **transient** or **entity** NameID — an opaque value re-issued on every login that cannot be used as an identity. Without it, SAML login for such an IdP fails closed.
- **group_mapping**: Maps SAML group claims to roles.

---

## Endpoints

- **GET** `/saml/login` — Redirects to the IdP for authentication.
- **POST** `/saml/acs` — Assertion Consumer Service (receives the SAML response).
- **GET** `/saml/metadata` — SP metadata.
- **GET** `/api/v1/saml/userinfo` — Returns SAML user attributes for the current session.
- **GET** `/api/v1/saml/enabled` — Returns whether SAML is enabled.
- **GET** `/api/v1/saml/config` — Get the SAML configuration (admin).
- **PUT** `/api/v1/saml/config` — Update the SAML configuration (admin).
- **POST** `/api/v1/saml/upload_sp_keycert` — Upload the SP key/certificate (admin).

---

## User & Group Mapping

- **user_mapping**: Defines which SAML attributes are used for email, surname, and given name.
- **group_mapping**: Determines admin/user roles based on SAML group values.
  - `attribute`: SAML group claim attribute.
  - `admin_value`: Value that grants admin rights.
  - `user_value`: Value that grants user rights.

---

## Example SAML Response (Excerpt)

```xml
<AttributeStatement>
  <Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress">
    <AttributeValue>user@example.com</AttributeValue>
  </Attribute>
  <Attribute Name="http://schemas.microsoft.com/ws/2008/06/identity/claims/groups">
    <AttributeValue>e25f7f74-df75-448f-9685-71fd21d35f07</AttributeValue>
  </Attribute>
</AttributeStatement>
```

---

## Metadata of the IdP

The metadata holds the signing certificates of the IdP, its sign-in address and its identifier. The server needs it to check a SAML sign-in. During a sign-in, only the browser of the user contacts the IdP. The nodes never use SAML.

`idp_metadata_mode` tells how the server gets it. The console has the same field on the SAML page.

| | `hybrid` | `online` | `offline` |
|---|---|---|---|
| Source | `idp_metadata_url`, and a local copy | `idp_metadata_url` only | `idp_metadata_file` only |
| Kept on the disk | `saml_idp_metadata.json`, next to `config.json` | Nothing: a copy left by the hybrid mode is deleted | The file that you give. A copy left by the hybrid mode is deleted |
| At startup | The copy is used at once. The IdP is contacted in the background: the start never waits | The IdP is contacted once, 15 seconds at most | The file is read. The IdP is never contacted, and no date is checked |
| Restart while the IdP is down | SAML works with the copy | SAML stays closed until the IdP answers | Not concerned |
| New certificate of the IdP | Found by itself, in one day at most | Found by itself, in one day at most | Replace the file |
| End date given by the IdP | SAML closes at that date without new metadata | The same | Only reported in the log |

Without this setting, the mode is `offline` when `idp_metadata_file` is set, and `hybrid` otherwise.

In every mode the server starts and serves the nodes, even without metadata, or when the SP key or certificate cannot be loaded. SAML sign-in is then closed, the open SAML sessions are not accepted, and the server tries again every minute: no restart is needed. Only an invalid setting stops the startup, such as a metadata URL without HTTPS or an unknown mode.

The SP files are only read at startup and when the SAML page is saved. A file that is deleted while the server runs is noticed at the next restart.

When you save the SAML page, the metadata is loaded first, without the local copy. If it cannot be, or if it is out of date, the change is refused and the current configuration stays.

### What the server refuses

New metadata, downloaded or read from a file, is only used when somebody can sign in with it: an identifier (`entityID`), a sign-in address, and signing certificates that can all be read. Otherwise the current metadata and the local copy stay, and the log gives the reason.

**The identifier of the IdP cannot change while the server runs.** The SAML accounts are bound to it. When a daily download gives another one, the server keeps the old metadata and logs an error. Save the SAML page to accept the new IdP: the accounts bound to the old one are then refused.

After a restart, the server compares with the local copy, even when this copy is too old to be used. Without one, there is nothing to compare with: the online mode, the offline mode and the first start of the hybrid mode accept the identifier that they find.

### Hybrid mode

The metadata is downloaded at startup, then every day. After a failure, the server tries again every hour and keeps the current metadata. The copy is only used for the URL it was downloaded from.

> **By default the copy has no limit of age.** If the IdP withdraws a compromised certificate while the server cannot reach it, the server goes on trusting that certificate. Set `idp_metadata_max_age_days` to limit this. **To stop it at once, disable SAML** on the SAML page. Another mode does not help while the IdP does not answer: the page refuses the change, and the old certificate stays accepted.

The service account needs the right to write in the folder of `config.json` to keep the copy: see [the permissions of the service account](installation.md#windows-deployment-best-practices). Otherwise a warning is logged and SAML works without it, but it stays closed after a restart while the IdP does not answer. The same right lets the server replace `config.json` in one step when you save a page of the console (2.0.1).

### Offline mode

1. Download the metadata of the IdP from a computer that can reach it.
2. Check that it comes from your IdP: this file decides who can sign in, administrators included. Only the administrators of the server must be able to change it.
3. Copy it on the server, for example as `idp_metadata.xml` next to `config.json`, and set:

   ```json
   "idp_metadata_mode": "offline",
   "idp_metadata_file": "idp_metadata.xml"
   ```

   A relative path starts at the folder of `config.json`.

The browsers of the users still have to reach the IdP.

**Replace the file before the IdP changes its certificate**, then save the SAML page or restart the server. Otherwise the SAML sign-ins fail.

### End dates

Two dates can stop SAML. `GET /api/v1/saml/config` gives both in `idp_metadata_status`, for example to raise an alert.

- **The end of the signing certificate** (`signing_certificates[].not_after`). It always exists: three years by default with Entra ID. A sign-in signed with a certificate that is out of date is refused, in every mode. The sessions that are open go on.
- **The end of the metadata** (`valid_until`). It is optional, and many IdPs, such as Entra ID, do not give it. In the hybrid and online modes, SAML sign-in closes at that date and the open SAML sessions are no longer accepted, until the server gets new metadata. The server renews it before.

Each certificate also has `days_remaining`, the number of full days left. `GET /metrics` gives the same numbers, and the [Zabbix template](Integrations.md#saml-sign-in-and-certificates-dsc_saml_) has alerts on them.

The **encryption certificate** is the one of this server, `sp_cert_file`, in `sp_certificate`. It is optional, and only used when the IdP encrypts its answers. Without it, the answers are still signed by the IdP and sent over HTTPS. This server still decrypts them after the end of the certificate, but the IdP can refuse to use it: renew it before, give it to the IdP, then save the SAML page or restart the server. The encryption certificate that an IdP can publish in its metadata is not used.

While SAML sign-in is open, a warning is logged every day from 30 days before the end of the last signing certificate and, in the offline mode, before the end of the file.

With Entra ID, use the metadata URL of the application, which ends with `?appid=...`: it holds the certificate of the application.

---

## Troubleshooting

- If you use an SP certificate, ensure that its file and the key file are present and valid. Without one, leave both settings empty.
- The `entity_id` must match the IdP configuration.
- The IdP metadata URL must be accessible by the server, except in the [offline mode](#offline-mode). For an outage, see [Metadata of the IdP](#metadata-of-the-idp). Keep a local administrator account in any case.
- An invalid setting (metadata URL that is not HTTPS, unknown mode) still stops the startup. A key or certificate that cannot be loaded does not (2.0.1): SAML sign-in is closed, and the log gives the reason.
- Check server logs for SAML errors or misconfigurations.
- User/group mapping must match the IdP's SAML attribute names and values.

### `SAML federated identity missing` (login refused)

The login handler resolves the account by an **immutable federated identity** —
the validated IdP issuer plus a **stable** subject. When it cannot determine a
stable subject it deliberately **fails closed** (no session is issued) rather
than bind an identity that changes on the next login. The message is logged as
`Missing immutable federated identity (issuer="…" subject="" reason="…")`.

There are two causes:

1. **The IdP issues a `transient` (or `entity`) NameID and `user_mapping.subject`
   is not configured.** This is the common case for Azure AD
   (`login.microsoftonline.com`), which re-issues an opaque NameID on every
   login. No code change can make a transient NameID stable: **add
   `user_mapping.subject`** pointing at a stable, immutable claim. For Azure AD
   use the object identifier:

   ```json
   "user_mapping": {
     "email": "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
     "givenname": "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname",
     "sn": "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname",
     "subject": "http://schemas.microsoft.com/identity/claims/objectidentifier"
   }
   ```

   Edit `config.json` (then restart the service) or persist it at runtime with
   `PUT /api/v1/saml/config` (hot-reload, no restart).

   > **Caution:** once users have been bound to a subject, the claim value must
   > stay stable. Do not change the `subject` claim afterwards (for example,
   > moving to a directory that re-issues object identifiers) without accounting
   > for the already-bound accounts.

2. **The IdP emits a stable *e-mail* NameID but it was rejected as unstable.**
   This is a historical case-sensitivity bug in `IsStableSAMLNameIDFormat`: the
   e-mail format URI is `...:nameid-format:emailAddress` (capital `A`), but the
   stable-format set was keyed on the lower-cased value and the lookup was
   case-sensitive, so a valid e-mail NameID was treated as unstable. Fixed in
   **v1.14.1** (the format set is now lower-cased and the lookup normalises the
   input to lower case). If you are on an older binary, upgrade to **v1.14.1**.

3. **The IdP uses a *mutable* NameID format (e-mail, `unspecified` or empty) and
   you want to keep accepting it.** Since **v2.0.0** the server only trusts a
   `persistent` NameID (or a subject from a configured `user_mapping.subject`
   claim) to bind a federated identity; the mutable formats are rejected by
   default (a fresh install keeps the DB setting `saml_allow_mutable_nameid =
   0`). To keep such bindings working — for example on an **upgrade**, where the
   migration sets the flag to `1` automatically when an existing SAML account is
   already bound with one of these formats — set `saml_allow_mutable_nameid` in
   the `dsc_settings` table (`GET`/`PUT /api/v1/dsc/settings`, admin). Turning
   it back off while SAML accounts are still bound with a mutable NameID is
   refused with `409` (pass `saml_allow_mutable_confirm_count` to confirm), and
   disabling it locks those accounts out on their next login. See the
   [Database Schema](DatabaseSchema.md) reference and the release note for
   [v2.0.0](releases/release_v2.0.0.md).

---

## Security Notes

- SAML authentication is only as secure as your IdP and SP key/cert management.
- Always use HTTPS for SAML endpoints.
- Rotate SP keys/certs periodically.

---

> For more details, see the SAML configuration in `config.json` and the code in `internal/auth/saml.go` and `internal/web/saml_login.go`.
