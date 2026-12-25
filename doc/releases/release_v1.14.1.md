# Release v1.14.1

Date: 2026-12-09

This is a bug-fix release for the SAML federated-login regression that could
surface as **"SAML federated identity missing"**. It also brings the version
markers onto the `1.14.1` line.

## API changes

**No API changes.** No endpoint, field or response shape changed.

## Changes

### Fix: SAML e-mail NameID rejected as unstable (login regression)

The SAML NameID **e-mail** format was keyed in `StableSAMLNameIDFormats` with the
lower-cased URI (`...:nameid-format:emailaddress`), but the `crewjam/saml` library
and real Identity Providers emit the canonical `...:nameid-format:emailAddress`
(capital `A`). Because the lookup was case-sensitive, a valid, stable e-mail
NameID was treated as **unstable** and the SAML login failed closed with
`Missing immutable federated identity`.

`IsStableSAMLNameIDFormat` now normalises both the stored keys and the incoming
format to lower case, so every casing of the stable formats (e-mail, persistent,
unspecified) is accepted while `transient` and `entity` (re-issued per login)
are still always rejected.

> **Operational note — transient NameID:** this fix only covers IdPs that emit a
> *stable* e-mail (or persistent/unspecified) NameID. If your IdP (for example
> Azure AD via `login.microsoftonline.com`) issues a **transient** NameID, no
> code fix can make it stable; you must configure the stable `user_mapping.subject`
> claim (e.g. `http://schemas.microsoft.com/identity/claims/objectidentifier`)
> via `config.json` or `PUT /api/v1/saml/config`.

## Impacted files

- `internal/auth/saml.go`
- `internal/auth/saml_test.go` (new)
- `build/version.json`
- `db/schema_sqlite.sql`
- `db/schema_mssql.sql`
- `db/migration_v1.14.1.sql` (new)
- `doc/README.md`
