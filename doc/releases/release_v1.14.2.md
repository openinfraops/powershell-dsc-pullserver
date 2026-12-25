# Release v1.14.2

Date: 2026-12-09

Bug-fix release: the user profile page now displays the account email, and the
version markers are raised to the `1.14.2` line.

## API changes

**No API changes.** No endpoint, field or response shape changed. `GET /api/v1/my`
already returned `email`; only the profile page now renders it.

## Changes

### Fix: display the email on the user profile page

The profile page (`/web/profile`) rendered the account name but left the **Mail**
field blank, even though `GET /api/v1/my` returns the user's `email`. `profile.js`
only populated the name element and never the email element. It now sets the
email element from `user.email`, so the profile shows both the name and the mail.

## Impacted files

- `web/profile.js`
- `build/version.json`
- `db/schema_sqlite.sql`
- `db/schema_mssql.sql`
- `db/migration_v1.14.2.sql` (new)
- `doc/README.md`
