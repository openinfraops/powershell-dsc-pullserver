# Releasing DSC Pull Server

This page describes how a release is cut, the quality gates it must pass, and the
release-candidate (RC) procedure used for a major/minor release. It complements
the per-version [release notes](README.md#release-notes) and the
[installation guide](installation.md).

The release is driven entirely by a git tag. Pushing a tag named `vX.Y.Z` (for
example `v2.0.0`) triggers [`.github/workflows/release.yml`](../.github/workflows/release.yml),
which builds the Windows binary, zips the PowerShell module, runs the SQL Server
migration test, and publishes a GitHub release with both artifacts.

---

## 1. The guard gates

Before anything is built, the `guard` job refuses a tag that is not safe to ship:

- **The tag commit must be reachable from `main`, or from a release branch
  (`vX.Y.Z`).** A tag can point at any commit; this refuses a tag on a branch
  that was never merged, so a release can never ship unmerged code. A **stable**
  tag (`v2.0.0`) must still be on `main`; a release **candidate** (`v2.0.0-rc1`)
  may instead be on a release branch (`v1.17.0`), because it is cut before the
  merge. The release-branch ruleset (`.github/rulesets/release_branches.json`)
  protects those branches so a candidate tag cannot be invalidated by a rewrite.
- **The tag must be a version** `v<major>.<minor>.<patch>` with an optional
  `-rc<N>` candidate suffix (for example `v2.0.0` or `v2.0.0-rc1`). Shell
  meta-characters are rejected so an untrusted tag name can never reach a build
  script.
- **The version markers must agree with the base version.** The base version is
  the tag without the leading `v` and without the `-rcN` suffix (`v2.0.0-rc1` →
  `2.0.0`). `build/version.json` (the app version in the repository), the
  highest-numbered schema migration's `db_version` stamp and
  `doc/releases/release_v<base>.md` must all carry the base version. This
  prevents shipping a binary whose reported version or schema stamp does not
  match the tag, and lets a candidate share the schema, markers and release note
  of the final release. Only the **built binary** carries the full candidate
  tag (`2.0.0-rc1`), so the About page and metrics show the candidate.

> **Release candidates.** `release.yml` ships **both** stable tags and release
> candidates. A stable tag publishes a GitHub **release** (not a pre-release); an
> `-rcN` tag publishes a GitHub **pre-release**, which never becomes "latest"
> (`prerelease: ${{ contains(github.ref_name, '-') }}`). A candidate reuses the
> release note of the final release and prepends a line flagging that it is not
> for production. The ordering is strict: `v2.0.0-rc1` < `v2.0.0-rc2` <
> `v2.0.0`.

---

## 2. Before you tag

1. **All tests green** on both engines. CI must be green on SQLite and SQL Server,
   including the [upgrade matrix](#4-upgrade-matrix).
2. **Bump the version** in `build/version.json` and the schema `db_version` stamp
   in the highest-numbered migration (both the `.sqlite` and `.mssql` variants).
   The release-note file `doc/releases/release_v<version>.md` must exist and use
   the [release-notes template](release-notes-template.md) (it has a mandatory
   **`API changes`** section).
3. **Update the support/version matrix.** `SECURITY.md` and `Integrations.md` must
   show the new version as supported, and `doc/README.md` must link the new
   release note.
4. **Confirm the migration is idempotent** and that the minimum supported source
   version is stated and enforced (see
   [Upgrade/Migration](installation.md#upgrademigration)). If the application
   account cannot be granted DDL rights, note that operators can use the two
   read-only subcommands `migrate --check` and `migrate --out` to hand a migration
   script to a DBA (see [Upgrade by a DBA](installation.md#upgrade-by-a-dba)).

---

## 3. Release-candidate (RC) procedure (major / minor)

For a major or minor release such as 2.0.0, cut a candidate, validate it on a
production-like database, then promote it.

1. **Freeze the branch** (for example `v1.17.0` for 2.0.0). Ensure items 1–17 of
   the release checklist are merged and CI is green.
2. **Cut a candidate** by tagging the merge commit with the candidate tag (for
   example `v2.0.0-rc1`) and pushing it. Because `release.yml` ships both stable
   and candidate tags, the candidate tag builds the artifacts, runs the SQL
   Server migration test and **publishes a GitHub pre-release** (never "latest")
   with the final release's note plus a "not for production" line. Run CI on the
   branch and validate the candidate against a production-like database (steps
   3–4 below).

   > **Migrations are frozen after `rc1`.** Once you publish a candidate, the
   > schema migrations (`0001`, `0002`, …) must not change: their checksum would
   > make the runner refuse the database of every tester. A schema change between
   > `rc1` and `rc2` goes into a **new** migration (`0003`), which must also stamp
   > `db_version` to the release version (the workflow guard requires the highest
   > migration to do so). Without a schema change, `rc1` → `rc2` → `2.0.0` does
   > nothing on the database.
3. **Recipe on a copy of a production-like database.** On a scratch machine/VM,
   copy a production-shaped database and upgrade it with the candidate binary,
   then check:
   - **Quarantine switch** — with `quarantine_enabled` on, a quarantined node
     receives no configuration; turning it off returns the pre-2.0 behaviour.
   - **Three-ring rollout** (`dev → rec/val → prod`) — a gate that starts closed,
     opens only after the observation window, and respects `freeze` / `pause`.
   - **Bulk tagging with overlap refusal** — a bulk tag that would overlap is
     refused without `confirm_overlap`, and succeeds with it.
   - **SAML login for an existing user** after upgrade (mutable NameID handling).
   - **A real Windows node end-to-end**: registration, `GetDscAction`, module
     download, report, certificate rotation.
   - **24 h soak**: run for 24 h and check the logs for secrets (no registration
     key, token, password or private-key material).
4. **Load check.** Poll a storm at your real fleet size and watch the SQLite
   pragmas and the new indexes; confirm queries stay bounded.
5. **Fix findings** on the branch, re-run the recipe (cut `rc2` if needed), then
   tag the **stable** version (`v2.0.0`) to publish the release.

---

## 4. Upgrade matrix

The F32 upgrade guarantee is enforced in CI:

- **SQLite** — the `upgrade-matrix` job runs
  `go test -run 'TestUpgrade_|TestMigrate' ./internal/store/`, which proves that
  a database upgraded from the pre-2.0 baseline ends up with the *same* schema as
  a fresh 2.0.0 install, that data (agent ids, defaults, `db_version`) is
  preserved, and that a second `migrate` is a no-op.
- **SQL Server** — the `mssql-test` job runs `TestMSSQL_*` on a real engine,
  including `TestMSSQL_UpgradeSchemaEqualsFresh`. It runs them with an English and
  with a French login, because the language of the login changes how SQL Server
  reads a date written as text.

The "legacy" starting schema in these tests is the **0001_initial baseline**
reconstructed by the test (the pre-2.0 schema), not a database produced by the
v1.16.0 binary. The test therefore proves the migration is correct *given* that
schema shape; to confirm that shape is byte-for-byte what a real v1.16.0
install writes, run the [recipe](#3-release-candidate-rc-procedure-major--minor)
on a copy of a production database before cutting the release.

The workflow `load.yml` runs the load tests of the rollout monitor every week, on
demand, and on the pull requests that change the rollout. Check that its last run is
green before a release.

A database whose recorded schema version is older than the minimum supported
source version (v1.16.0) is refused with an explicit "upgrade to the most recent
v1.16.x release first" message.

---

## 5. Tag and publish

Once the recipe passes and the branch is on a stable version, tag and push:

```sh
git tag v2.0.0 <merge-commit>        # the tag commit must be on main
git push origin v2.0.0
```

**Merge first, then tag, and check the commit of the tag.** The guard accepts any commit that is
on `main`, including the previous release: `v2.0.0-rc6` was tagged before its pull request was
merged, and shipped the code of rc5. This must print the merge commit:

```sh
git fetch --tags origin
git log -1 --oneline v2.0.0
```

A published tag is not moved: publish the next candidate instead.

`release.yml` then builds the binary + PowerShell module, runs SQL Server tests,
and publishes the GitHub release (not a pre-release) with both artifacts and the
release-note body. Verify the release page shows both archives and the correct
version.

---

## 6. Post-release

- Confirm the support/version matrix shows the new version as the latest.
- If a security-relevant finding is discovered during any of this, file a
  **private GitHub Security Advisory** (see `SECURITY.md`), not a public issue or
  pull request.
