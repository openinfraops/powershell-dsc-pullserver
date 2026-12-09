# Release v1.13.1

Date: 2026-12-09

This release fixes a stored cross-site scripting (XSS) vulnerability in the
administrator Users page. When SAML provisioning is enabled and the identity
provider lets an ordinary user control a mapped name or email claim, the claim is
stored in the user profile and later rendered by the Users table without HTML
escaping. An administrator opening `/web/users` could execute attacker-controlled
script in the application origin.

## API changes

**No API changes.** The Users list endpoint (`GET /api/v1/users`) still returns
the stored profile fields unchanged. The stored-XSS fix is applied at rendering
time in the administrator Users table: the `first_name`, `last_name`, `email`,
`created_at` and `last_logon_date` cells are now HTML-escaped text. No endpoint,
field or response shape changed.

## Changes

### Stored XSS: escape the Users-table profile cells

The SAML login handler copies mapped email, given-name and surname claims directly
into the user profile and persists them (`handlers/saml_login.go`). `GET
/api/v1/users` returns those values, and `web/users.js` supplied them to
DataTables as ordinary string columns with no cell renderer, so DataTables'
default HTML-capable string-cell writer assigned the value directly to the cell
markup. A SAML-controlled value such as `<img src=x onerror=alert(1)>` therefore
executed when an administrator later opened the protected `/web/users` page. The
attacker only needs an ordinary permitted SAML account (provisioned with the
`user` role); administrator access is the victim context, not an attacker
prerequisite.

The Users table now renders every text column through a page-local `esc` helper
(the same pattern already used for the stored-XSS fixes on the node-name/report
and admin-audit tables), so the cells are HTML-escaped text and markup can no
longer be interpreted. The attacker-controllable columns are `first_name`,
`last_name` and `email`; the server-derived `created_at` / `last_logon_date`
columns are escaped too for defense in depth.

## Impacted files

- `web/users.js`
- `doc/release_v1.13.1.md`
