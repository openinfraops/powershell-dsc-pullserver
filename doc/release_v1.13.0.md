# Release v1.13.0

Date: 2026-12-08

This release fixes a stored cross-site scripting (XSS) vulnerability in the
administrator audit page: an unauthenticated failed-login request could store
attacker-controlled markup in an audit record, and the audit table rendered the
affected fields without HTML escaping, so the payload would execute in the
application's origin when an administrator opened the page.

## API changes

**No API changes.** The `/api/v1/audit` endpoint still returns the stored audit
values unchanged; the fix is applied at rendering time in the admin audit table
(the cells are now HTML-escaped text), so no endpoint, field or response shape
changed.

## Changes

### Stored XSS: escape audit-table cells

The login handler's "no such user" branch records the request-controlled
username in both the audit user-email field and the failure details. The
`/web/admin/audit` DataTables table rendered `UserEmail`, `Target` and `Details`
with no cell renderer, so DataTables' default HTML-capable string-cell writer
assigned the value directly to the cell markup. An unauthenticated attacker
needs only one failed-login request (rate-limiter permitting) to poison the
stored record; it executes when an administrator later visits the protected
audit page.

The admin audit table now renders every text column through a page-local `esc`
helper (the same pattern already used for the node-name/report stored-XSS fix),
so the cells are HTML-escaped text and markup can no longer be interpreted.
All columns are escaped for defense in depth; the attacker-controllable free-text
columns are `UserEmail`, `Target` and `Details`.

## Impacted files

- `web/admin_audit.js`
- `doc/release_v1.13.0.md`
