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
- **idp_metadata_file** (optional, empty by default): path of a metadata file on the server. The URL is then not used: see [Server without access to the Internet](#server-without-access-to-the-internet).
- **idp_metadata_max_age_days** (optional, `0` by default: no limit): number of days during which the local copy of the metadata can be used. See [When the IdP cannot be reached](#when-the-idp-cannot-be-reached).
- **sp_key_file**: Path to the SP private key.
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

The metadata holds the signing certificate of the IdP, its sign-in address and its identifier. The server needs it to check a SAML sign-in. The server downloads it at each start and when the SAML configuration is saved. During a sign-in, only the browser of the user contacts the IdP. The nodes never use SAML.

### When the IdP cannot be reached

The last metadata downloaded is kept in `saml_idp_metadata.json`, next to `config.json`:

| At startup | Result |
|---|---|
| The IdP answers | Its metadata is used, and the copy is replaced |
| The IdP answers, but its metadata is out of date | The same as "no copy" below |
| No answer, there is a copy | The copy is used until it expires, and the download is tried again every hour |
| No answer, no copy or an expired one | The server starts and serves the nodes. SAML sign-in is refused, the open SAML sessions are not accepted, and the download is tried again every minute |

The copy is only used for the URL it was downloaded from. A warning in the log gives its date. SAML follows the IdP again without a restart once it answers.

The copy expires at the [end date given by the IdP](#end-date-of-the-metadata), or after `idp_metadata_max_age_days`, whichever comes first.

> **Without either, the copy never expires.** Many IdPs give no date. If the IdP withdraws a compromised certificate while the server cannot reach it, the server goes on trusting that certificate. Set `idp_metadata_max_age_days` to limit this. To stop it at once, disable SAML, or delete `saml_idp_metadata.json` and restart.

When you save the SAML page, the copy is never used: if the IdP does not answer, the change is refused and the current configuration stays.

The service account needs the right to write in the folder of `config.json` to keep the copy. Otherwise a warning is logged and SAML works without it. The same right lets the server replace `config.json` in one step when you save a page of the console (2.0.1).

### End date of the metadata

An IdP can write in its metadata a date after which it must no longer be trusted: `validUntil`. It is optional, and many IdPs do not give it: nothing expires then.

The server checks this date for all the metadata that it uses: downloaded, local copy or file (2.0.1). **At that date, SAML sign-in is closed and the open SAML sessions are no longer accepted**, even while the server runs. The nodes are still served, and the local accounts still work.

- **Downloaded:** the server downloads the metadata again at least every day, and more often as the date comes. You have nothing to do while the IdP answers and renews the date.
- **File:** the server reads the file again at the same rhythm. A warning is logged from 30 days before the date: replace the file in time. SAML opens again one minute at most after you replace a file that expired.
- When you save the SAML page, metadata that is out of date is refused.

`GET /api/v1/saml/config` gives the date in `idp_metadata_status.expires_at`, for example to raise an alert.

### Server without access to the Internet

1. Download the metadata of the IdP from a computer that can reach it.
2. Check that it comes from your IdP: this file decides who can sign in, administrators included. Only the administrators of the server must be able to change it.
3. Copy it on the server, for example as `idp_metadata.xml` next to `config.json`, and set:

   ```json
   "idp_metadata_file": "idp_metadata.xml"
   ```

   The console has the same field on the SAML page. A relative path starts at the folder of `config.json`.

The server then never contacts the IdP. The browsers of the users still have to reach it.

**Replace the file when the IdP changes its certificate**, and before its [end date](#end-date-of-the-metadata) if it has one, then save the SAML page or restart the server. Otherwise the SAML sign-ins fail. A missing or invalid file stops the startup, like a missing key.

---

## Troubleshooting

- Ensure SP certificate and key files are present and valid.
- The `entity_id` must match the IdP configuration.
- The IdP metadata URL must be accessible by the server, unless you give a [metadata file](#server-without-access-to-the-internet). For an outage, see [When the IdP cannot be reached](#when-the-idp-cannot-be-reached). Keep a local administrator account in any case.
- An invalid configuration (key or certificate missing, metadata URL that is not HTTPS) still stops the startup.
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
