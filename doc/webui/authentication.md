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

## Passwords of the local accounts

**Change your own password** on your profile page (2.0.3). The current password is needed. Your other console sessions are closed, the one that you use stays open, and your API tokens keep working. After 5 wrong current passwords, wait 15 minutes (the limits are below). An account that signs in with SAML does not see the form: its password belongs to the identity provider.

**Forgotten password:** another administrator sets a new one in Administration > Users. An administrator cannot do it for their own account, where the current password is always needed. Keep two administrator accounts.

**What this does not prevent:** an administrator has every right on the other accounts. Somebody who holds the session or the API token of an administrator can create another administrator, or an API token for one, and change the first account with it. The audit shows each step. After a compromise, check the accounts and the tokens of **all** the administrators.

**Rules for the passwords** (2.0.3): an administrator chooses them in Administration > Authentication.

| Rule | Default |
|---|---|
| Minimum length, 8 to 30 characters | 12 |
| Upper case letter, lower case letter, digit, special character (one switch each) | off |
| Refuse a password that contains the first name, the last name or the e-mail of the user | on |
| Previous passwords that cannot be used again, 0 to 24 | 0 (off) |
| Maximum age of a password, 0 to 3650 days | 0 (off) |
| New password at the first sign-in, and after a reset by an administrator | on |
| Failed sign-ins before a block: on one account, and on all accounts, from one address | 5 and 20 |
| Time during which a failure counts | 15 minutes |

- They apply when a password is **set**: account created, password changed, password reset. The current passwords keep working, also after the update to 2.0.3.
- A password has at most 72 bytes: a letter with an accent counts for two.
- For the last rule, the part of the e-mail before `@` counts, and a name of one or two letters is ignored.
- The password of `init-bootstrap-admin` always meets the rules.
- **New password required.** The sign-in works, but the session only opens the page `/web/password` until another password is chosen. The other routes of the API answer `403`. Nobody is locked out, the last administrator included. An account that signs in with SAML is not concerned, and **the API tokens of the account keep working**.
- An account that existed before the update to 2.0.3 is not asked for a new password. The age of its password starts at the update.
- The previous passwords are kept as hashes, and only while the rule is on. When the number is lowered or set to 0, the hashes that are no longer needed are deleted at once.
- The limits on the failed sign-ins apply at once. They also apply to the current password of the form above.
- Each change of a rule is in the [audit](../Audit.md), with the old and the new value.

A long password protects more than the rules on characters: this is why they are off by default.

## API tokens

A script, Terraform or a monitoring tool signs in with an API token, sent as `Authorization: Token <token>`. Create it on the profile page of the account that it belongs to.

**Every token has an expiry date** (2.0.3). An expired token is refused with a `401`, on the API and on `/metrics`. There is no token without an end, not even for a service account.

- The lifetime is chosen at the creation, up to the maximum set in Administration > Authentication: 365 days by default, and never more. A shorter maximum applies to the next tokens, not to those that exist.
- **The tokens created before 2.0.3 keep working after the update.** They end 365 days after it.

### Renew a token

1. Create another token on the profile page, or with `POST /api/v1/users/{id}/tokens`.
2. Change it where it is used: the macro of Zabbix, the variable of Terraform, the secret of the script. Both tokens work in the meantime.
3. Look at **Last use** on the profile page: it moves for the new one, and stops for the old one. It is written once per hour for each token.
4. Revoke the old one.

An account has at most 10 active tokens. The expired ones do not count.

### Warnings before the end

| Where | Who | When |
|---|---|---|
| Profile page | the owner | from 30 days before the end, in red from 7 days |
| Window after the sign-in | the owner, and the administrators for every account | from 30 days before the end, again from 7 days, and for an expired token that is still used |
| Security notifications | the administrators | the same, one notification for each step. The task `API token check` runs every 6 hours |
| `/metrics` and the Zabbix template | the monitoring | see [Integrations](../Integrations.md#api-tokens-dsc_api_tokens_) |

For a token of less than 90 days, the first warning comes in the last third of its lifetime. For less than 70 days, the urgent one comes in the last tenth. A token created for 5 days is not announced at once.

The page Administration > Users lists the tokens of all the accounts, the first to end first. An administrator can revoke them there.

The creation, the revocation and the deletion of a token are in the [audit](../Audit.md), with its label and its owner.

**A token can create another one**, so that a script renews its own. The audit then names the token that was used, and the administrators get a security notification: one for each token that does it, with a count. After a compromise, a new password is not enough: revoke the tokens of the account too.

## Console session lifetime and renewal

A browser console session is a short-lived JWT held in an `HttpOnly` cookie. It is **not** a "stay signed in" session: an idle tab expires, and the session is only renewed while you are actually working.

- **Idle lifetime** (`web_ui.session_idle_minutes`, default **60**): an issued token and its cookie are valid for this many minutes. An operator who keeps working is not signed out every hour, because the session is renewed on activity.
- **Absolute maximum** (`web_ui.session_max_hours`, default **12**): the session may last at most this long from its start (`auth_time`), whatever the activity. Once exceeded, renewal is refused (401) and the operator must sign in again.
- **Renewal endpoint** `POST /api/v1/session/refresh` issues a fresh token and cookie, keeping the absolute session start and re-reading the current role and active flag from the database. It refuses tokens issued from an `Authorization` header (API clients keep their own token) and a session that is inactive or past the maximum.
- **Renewal is activity-driven.** The browser renews on a click, key press or form submit — never on background traffic (the notification poll, the ring monitor). Renewal is throttled to once per 5 minutes and only happens once less than half the idle lifetime remains, so a forgotten tab is not kept alive for ever.
- **Recorded on the server.** Each login is a row of `user_sessions` and the token names it. A session ends at once, even for a copied cookie:
  - on **logout** (that session only; other devices stay signed in);
  - on a **password change** (every session of the account, except the one making the change);
  - when the account is **disabled** or **deleted**. Enabling it again does not bring the sessions back.

  A SAML sign-in opens one console session, within 2 minutes of the IdP's answer. A copy of the `saml_session` cookie cannot open another one after a logout: the sign-in starts again at the IdP.

  API tokens are not affected by a logout or a password change: revoke them separately. Deleting an account deletes its tokens.
- **Role change.** The role is read from the database on every request, so a demotion takes effect at once.
- **On expiry.** The `jwt_session.js` wrapper shows a "Your session has expired" modal with a "Sign in again" button that navigates to `/web/login?next=<same-origin relative path>`. The `next` target is validated server-side (same-origin, under `/web`, no scheme/`//`/backslash/`..`) so it can never become an open redirect. A "Your session expires in N min" banner appears 5 minutes before expiry, but only for a tab that has had user activity.
- **Near the absolute maximum**, the banner reads "Your session ends in N min. You will have to sign in again; save your work." and has no "Stay signed in" button, because a renewal cannot extend the session any further.
- **Accepted values.** `session_idle_minutes` must be between 5 and 1440, `session_max_hours` between 1 and 168, and the idle lifetime cannot exceed the maximum; otherwise the server refuses to start. An absent setting, or `0`, uses the default.
- **Expiry is exposed** in `/api/v1/my` and the login response
  (`session_expires_at`, `session_max_expires_at`, `session_idle_minutes`) so the client can warn and renew; the cookie itself stays `HttpOnly`.
- **Observability.** Authentication refusals are logged with a reason (`expired`, `invalid_signature`, `inactive_user`, `saml_revoked`, `missing`, `max_exceeded`, `api_client_refused`, `invalid_api_token`, `cross_origin`, `session_ended`, `database_error`, `password_change_required`, `expired_api_token`) and counted in the `auth_rejections_total{reason}` metric, so an administrator can tell "no errors" from "errors nobody records". The log is rate-limited so an expired tab polling does not flood it. `session_ended` means that the session was ended on the server, or that the token was issued before 2.0.0-rc4. `invalid_api_token` means that an `Authorization: Token ...` header carried an unknown or revoked API token, and `expired_api_token` an expired one (2.0.3): look for a script or a monitoring tool that still uses an old token.
- The cookie is `Secure` unconditionally. Behind a plain-HTTP front (a hostname other than `localhost`) a browser drops it and the login loops.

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

- `sp_key_file`: Path to the Service Provider's private key file, to decrypt the answers of an IdP that encrypts them. Optional since 2.0.1, with `sp_cert_file`. The server does not sign its SAML requests.
- `sp_cert_file`: Path to the Service Provider's public certificate file, that the Identity Provider uses to encrypt its answers. Optional since 2.0.1, with `sp_key_file`.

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

