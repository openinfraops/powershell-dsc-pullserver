# Release v1.13.1

Date: 2026-12-09

This release fixes three stored cross-site scripting (XSS) vulnerabilities:

- In the administrator **Users page**: when SAML provisioning is enabled and the
  identity provider lets an ordinary user control a mapped name or email claim,
  the claim is stored in the user profile and later rendered by the Users table
  without HTML escaping. An administrator opening `/web/users` could execute
  attacker-controlled script in the application origin.
- In the **node detail page**: an administrator can store an arbitrary agent tag
  (key/value) that is later interpolated into HTML and inserted with
  `jQuery.html()` without escaping, so the script executes when another
  authenticated user views the affected node.
- In the **custom properties page**: an administrator can store a property
  name/description that is later interpolated into HTML and inserted with
  `$('#propertiesTable tbody').html(...)` without escaping, so the script executes
  when any authenticated user opens the properties page.

## API changes

**No API changes.** The Users list endpoint (`GET /api/v1/users`), the agent tag
endpoints (`PUT`/`GET /api/v1/agents/{id}/tags`) and the properties endpoints
(`GET`/`POST`/`PUT /api/v1/properties`) still return the stored values unchanged.
All stored-XSS fixes are applied at rendering time: the Users-table profile cells,
the node tag key/value text (and their `data-*` attributes), and the properties
name/description cells (and the `data-id` attributes) are now HTML-escaped. No
endpoint, field or response shape changed.

## Changes

### Stored XSS: escape the custom-property name/description text

The property create/update handlers persist administrator-supplied `name` and
`description` values unchanged (`handlers/properties_api.go`). The authenticated
properties page retrieved those values and concatenated them into table-row HTML
before passing the result to `$('#propertiesTable tbody').html(tbody)`
(`web/properties.js`). A property name or description such as an `<img>` element
with an `onerror` handler therefore executed in the pull-server origin when any
authenticated user opened the properties page — the page is protected by web
authentication only, so an authenticated non-administrator can be the victim.

The property cells are now rendered through a page-local `esc` helper (the same
pattern used for the other stored-XSS fixes): `id`, `name`, `description`,
`priority` and the `data-id` attributes are HTML-escaped text, so markup can no
longer be interpreted. The per-node properties list (`web/node_properties.js`)
already rendered the property name via `jQuery.text()`, which is safe.

### Stored XSS: escape the node agent-tag key/value text

The admin-only tag write path (`PUT /api/v1/agents/{id}/tags`) accepts arbitrary
non-empty key and value strings and persists them unchanged. `renderAgentTags()`
concatenated those values into HTML text and, for administrators, into quoted
`data-key` / `data-value` attributes **without** applying the existing
`escapeHtml` helper; `renderAll()` then inserted the result with
`$('#agent-tags-block').html(...)`. A tag value such as an `<img>` element with an
event handler therefore executed in the pull-server origin when any authenticated
user opened the affected node. This is a cross-user stored-XSS issue: an
administrator (or compromised admin account) plants the tag, and a normal
authenticated victim executing the payload triggers same-origin requests.

The tag key and value are now passed through `escapeHtml` in both the array and
scalar render branches, including the `data-key` / `data-value` attributes, so
the cells and attributes are HTML-escaped text and markup can no longer be
interpreted. The tag-filter dropdown in the node list already escaped via `esc`.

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

- `web/node.js`
- `web/users.js`
- `web/properties.js`
- `doc/release_v1.13.1.md`
