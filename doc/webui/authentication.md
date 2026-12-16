# Authentication

This page explains the authentication mechanisms available in the DSC Pull Server web interface.

## Supported Methods
- Local authentication (username/password)
- SAML Single Sign-On (SSO)

> **First local admin:** the server never creates a default admin account. Create the first administrator locally, once, with:
> ```
> DSC-Admin-Console.exe init-bootstrap-admin
> ```
> This generates a single-use 30-character random password and prints it on the console. See [Security](../dscpull/security.md) for details.

## SAML Configuration

SAML Single Sign-On (SSO) allows integration with enterprise identity providers (IdP) for centralized authentication.

#### Field Descriptions

- `email`: SAML attribute for user email.
- `sn`: SAML attribute for surname (last name).
- `givenName`: SAML attribute for given name (first name).
- `subject`: **Stable identity** SAML attribute used as the immutable federated identity instead of the assertion Subject/NameID. Set this when your IdP issues a transient or entity NameID (an opaque value re-issued on every login, e.g. Azure AD); otherwise login will be refused. Example: `"http://schemas.microsoft.com/identity/claims/objectidentifier"`.
- `lax_mode` (**boolean, default `false`**): when `true`, the login handler **auto-binds** a legacy SAML account that is **not yet bound to a stable identity** to the stable subject of the current assertion, instead of failing closed. It only ever switches **eligible** accounts (unbound / transient / entity binding) — an account **already bound to a stable identity is never switched** (that would re-open the mutable-email binding / account takeover). Every switch is audited (`saml.migration.switched`); a startup warning is logged when enabled. **⚠️ Risky:** it re-opens the low-privilege e-mail-reassignment vector for the accounts it switches (a different principal that now owns the e-mail would be bound to that account). Prefer the explicit, audited `migrate-saml-account` command; leave `lax_mode` off (default) unless you need the automatic switch during a migration.
- `group_mapping::attribute`: SAML attribute containing group or role attributes value(s).
- `admin_value`: Value identifying admin group(s).
- `user_value`: Value identifying user group(s).

**Important:** SAML role mapping (from group_mapping) always takes precedence over roles configured directly in the application. If a user is mapped as admin via SAML, they will have admin rights regardless of local settings.

- `sp_key_file`: Path to the Service Provider's private key file. This key is used to sign SAML requests and responses, ensuring their authenticity.
- `sp_cert_file`: Path to the Service Provider's public certificate file. This certificate is used by the Identity Provider to verify the signature of SAML requests and responses.

### Setup Steps

1. Obtain the SAML metadata URL (XML) from your IdP administrator (the application must have access to it).
2. Configure the Service Provider (SP) settings: entity ID, ACS URL, certificate, and private key.
3. Map SAML groups/roles to application roles (admin/user) in the configuration file.

### User Mapping

- SAML attributes (such as email, group, role) are mapped to local user accounts using the `user_mapping` section.
- Admins can define mapping rules in config.json for automatic role assignment.
- If a SAML user does not exist locally, an account can be created automatically (if enabled in the application settings).

### Security Notes

- All SAML login attempts and errors are logged for auditing.

### Account identity (immutable federated binding)

A SAML account is bound to its **immutable federated identity** — the IdP issuer
(`saml_issuer`) + a **stable** subject (`saml_subject`, from the configured
`subject` claim or a stable NameID) — **never to the mutable e-mail**. The e-mail
is only mutable profile data. This prevents a different principal from reusing a
former principal's account when the IdP reassigns an e-mail or lets a user
control that claim. If no stable subject can be resolved (a transient/entity
NameID with no `subject` claim), login is **refused** (fail-closed).

An account that is not yet bound to a stable identity — a legacy account with an
empty/unbound `saml_issuer`/`saml_subject`, or one bound to a transient/entity
NameID (re-issued on every login) — cannot be resolved by the immutable identity
and its login is **denied** (never auto-bound by e-mail). To migrate such an
account, an administrator promotes a **verified** stable subject once:

1. When the user attempts to log in, the server **captures** the stable subject
   into the non-authoritative `saml_subject_pending` columns (no admin action
   needed to consolidate the data). The login is still denied until promoted.
2. List the accounts awaiting migration and their captured subject:
   ```
   .\DSC-Admin-Console.exe list-saml-migratable
   ```
3. Seal the migration with the verified subject (use `--subject` to override the
   captured value; `--issuer` defaults to the IdP entity ID the server resolves,
   or pass it explicitly):
   ```
   .\DSC-Admin-Console.exe migrate-saml-account --email <email>
   .\DSC-Admin-Console.exe migrate-saml-account --email <email> --subject <stable-subject>
   ```
   The command only ever promotes an account that is not yet bound to a stable
   identity (fail-closed: a local account or an already-bound account is refused)
   and writes an audit entry (`saml.migration.promoted`). After promotion the
   account resolves by `(saml_issuer, saml_subject)` and the user logs in normally.

### Example Configuration for Entra (config.json)

```json
{
    "saml": {
        "enabled": true,
        "entity_id": "https://dsc-dev.local",
        "idp_metadata_url": "https://login.microsoftonline.com/yourtenantID/FederationMetadata/2007-06/FederationMetadata.xml?appid=appId",
        "sp_key_file": "sp.key",
        "sp_cert_file": "sp.crt.pem",
        "user_mapping": {
            "email": "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
            "sn": "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname",
            "givenName": "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname"
        },
        "group_mapping": {
            "attribute": "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
            "admin_value": "9f59531c-ae20-42b6-be94-a4dae3623eb0",
            "user_value": "b79fbf4d-3ef9-4689-8143-76b194e85509"
        }
    }
}
```
**Web UI configuration**

The SAML settings can be managed from the administration interface, including the IdP metadata URL, service-provider key and certificate, and claim mappings:

![Web UI SAML authentication configuration](../img/saml_config.jpg)

**Configuration on azure side**

![Entra Configuration Example](../img/entra_conf_example.jpg)

**Note:** This configuration can be managed either via the web interface (admin only) or by editing the config file directly. The web UI updates the config file in place.

