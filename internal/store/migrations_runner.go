package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Migration is one ordered, versioned schema change. Each migration carries two
// embedded SQL variants: a SQLite file and an MSSQL file. The struct is just the
// identity (version + name); the SQL itself lives in migrations/<NNNN>_<name>.
// sqlite.sql and migrations/<NNNN>_<name>.mssql.sql, loaded via migrationsFS.
//
// The runner is the single source of truth for the database schema (F26/FN3):
// the old schema_*.sql files, the manual migration_v*.sql scripts and the
// start-up *_schema_ensure.go functions are folded into this ordered list, so
// the three sources can no longer disagree (the root cause of F7 and F12).
type Migration struct {
	Version int
	Name    string
	// Baseline marks a migration that represents the state already baked into a
	// database created by the old schema+ensure code. The runner's compatibility
	// step stamps such a migration for a legacy database instead of re-running it.
	Baseline bool
	// Preflight runs in Go immediately before a migration's SQL is applied (only
	// when the migration is pending, i.e. not yet recorded as applied). It lets a
	// migration inspect/canonicalise data that the SQL alone cannot safely handle:
	// a return error refuses the migration and leaves the database untouched. See
	// preflightAgentIDCanonicalisation for migration 0002.
	Preflight func(database *sql.DB, drv string) error
}

// migrationSQL is a resolved migration whose SQL text has been loaded from the
// embedded files. It is what the runner actually applies.
type migrationSQL struct {
	Migration
	SQLText string
}

// loadMigrations resolves every migration in the list to its embedded SQL for the
// given dialect.
func loadMigrations(drv string) ([]migrationSQL, error) {
	list := migrationList()
	out := make([]migrationSQL, 0, len(list))
	for _, m := range list {
		b, err := readMigrationSQL(m, drv)
		if err != nil {
			return nil, err
		}
		out = append(out, migrationSQL{Migration: m, SQLText: string(b)})
	}
	return out, nil
}

// migrationList is the authoritative, ordered list of schema migrations. Adding
// an entry here (with its two embedded SQL files) is how any future schema change
// is applied. The version numbers must be strictly increasing and never reused.
func migrationList() []Migration {
	return []Migration{
		{Version: 1, Name: "initial", Baseline: true},
		{Version: 2, Name: "v2_0_0", Preflight: preflightAgentIDCanonicalisation},
		{Version: 3, Name: "v2_0_0_config_apply_state"},
		{Version: 4, Name: "v2_0_0_user_sessions"},
		{Version: 5, Name: "v2_0_0_approved_members"},
		{Version: 6, Name: "v2_0_1"},
		{Version: 7, Name: "v2_0_1_mof_commit"},
		{Version: 8, Name: "v2_0_1_status_indexes"},
		{Version: 9, Name: "v2_0_1_node_identity"},
		{Version: 10, Name: "v2_0_1_console_release"},
		{Version: 11, Name: "v2_0_2_reencrypted_version"},
		{Version: 12, Name: "v2_0_2_reenroll_trashed"},
		{Version: 13, Name: "v2_0_3_authentication"},
		{Version: 14, Name: "v2_0_3_password_lifetime"},
		{Version: 15, Name: "v2_0_3_token_lifetime"},
	}
}

// dialect returns the file suffix for a database driver.
func dialect(driver string) string {
	if IsMSSQL(driver) {
		return "mssql"
	}
	return "sqlite"
}

// readMigrationSQL loads the embedded SQL variant for a migration and dialect.
func readMigrationSQL(m Migration, drv string) ([]byte, error) {
	file := fmt.Sprintf("migrations/%04d_%s.%s.sql", m.Version, m.Name, dialect(drv))
	b, err := migrationsFS.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("read embedded migration %s: %w", file, err)
	}
	return b, nil
}

// computeChecksum returns a stable hex hash of a migration's SQL content. It is
// stored in schema_migrations so that a modified migration (a checksum change) is
// detected and refused at start-up instead of silently drifting the schema.
func computeChecksum(sqlText string) string {
	sum := sha256.Sum256([]byte(sqlText))
	return hex.EncodeToString(sum[:])
}

// schemaMigrationsTableDDL returns the idempotent DDL that creates the
// schema_migrations bookkeeping table, per dialect.
func schemaMigrationsTableDDL(drv string) string {
	if dialect(drv) == "mssql" {
		return `IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='schema_migrations' AND xtype='U')
CREATE TABLE schema_migrations (
    version INT NOT NULL PRIMARY KEY,
    name NVARCHAR(128) NOT NULL,
    checksum NVARCHAR(64) NOT NULL,
    applied_at NVARCHAR(32) NOT NULL
)`
	}
	return `CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER NOT NULL PRIMARY KEY,
    name TEXT NOT NULL,
    checksum TEXT NOT NULL,
    applied_at TEXT NOT NULL
)`
}

// ensureMigrationsTable creates the schema_migrations table if it does not exist.
func ensureMigrationsTable(database *sql.DB, drv string) error {
	_, err := database.Exec(schemaMigrationsTableDDL(drv))
	return err
}

// appliedMigrations returns the version -> checksum map of migrations that have
// already been applied. A missing schema_migrations table is treated as "nothing
// applied" (it is created by ensureMigrationsTable first).
func appliedMigrations(database *sql.DB) (map[int]string, error) {
	rows, err := database.Query(`SELECT version, checksum FROM schema_migrations`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[int]string)
	for rows.Next() {
		var version int
		var checksum string
		if err := rows.Scan(&version, &checksum); err != nil {
			return nil, err
		}
		out[version] = checksum
	}
	return out, rows.Err()
}

// AppliedMigrations returns the versions of migrations recorded as applied, in
// ascending order. It exposes the migration state to the `server --migrate` CLI
// path so an operator can see what has already been applied.
func AppliedMigrations(database *sql.DB) ([]int, error) {
	applied, err := appliedMigrations(database)
	if err != nil {
		return nil, err
	}
	out := make([]int, 0, len(applied))
	for v := range applied {
		out = append(out, v)
	}
	sort.Ints(out)
	return out, nil
}

// Migrate is the start-up entry point. It applies every pending migration to the
// database in order, recording each in schema_migrations. It refuses to start if:
//   - a checksum of an already-applied migration no longer matches the embedded
//     SQL (a migration was modified after it ran), or
//   - the database has a migration version newer than this binary (a downgrade).
//
// The baseline migration (0001_initial) is idempotent (CREATE IF NOT EXISTS plus
// guarded ALTER / IF NOT EXISTS indexes), so running it against a database that
// the old schema+ensure code created is a safe no-op: it brings such a database
// to the current state and stamps it as version 1 — the "thin compatibility step"
// that recognises a database created by the old ensure code (F26/FN3).
func Migrate(database *sql.DB, driver string) error {
	drv := normalizeDriver(driver)
	ms, err := loadMigrations(drv)
	if err != nil {
		return err
	}
	// F32: refuse an upgrade from a source schema older than the minimum supported
	// version (the "upgrade to X first" path). A fresh install has no recorded
	// db_version yet, so it is never refused; this only guards a real upgrade.
	if err := refuseOlderSourceVersion(database); err != nil {
		return err
	}
	if err := ensureMigrationsTable(database, drv); err != nil {
		return fmt.Errorf("ensure schema_migrations table: %w", err)
	}
	if err := stampLegacyBaseline(database, drv, ms); err != nil {
		return err
	}
	return migrateSet(database, drv, ms)
}

// MinSupportedSourceVersion is the oldest schema version an operator may upgrade
// to 2.0.0 from. The 0001 baseline represents the pre-2.0 schema; a database
// whose recorded db_version is older than this must first be upgraded to the most
// recent supported release of that line, then to 2.0.0. See doc/installation.md
// and the 2.0.0 release note.
const MinSupportedSourceVersion = "1.16.0"

// refuseOlderSourceVersion returns an error when the database already records a
// schema version that is older than MinSupportedSourceVersion. It is read before
// the baseline / migrations run, so the pre-upgrade version is still intact. A
// database with no recorded version (a fresh install) is never refused.
func refuseOlderSourceVersion(database *sql.DB) error {
	stored := readDBVersion(database)
	if stored == "" {
		return nil
	}
	if versionIsOlder(stored, MinSupportedSourceVersion) {
		return fmt.Errorf("database schema version %s is older than the minimum supported source version %s; upgrade to the most recent v1.16.x release first, then to 2.0.0", stored, MinSupportedSourceVersion)
	}
	return nil
}

// stampLegacyBaseline is the "thin compatibility step" (F26/FN3): it recognises a
// database created by the old schema+ensure code — the core tables exist but the
// schema_migrations table is empty — and stamps the baseline migrations as already
// applied without re-running them. The old ensure functions already brought such a
// database to the current state on a previous start-up, so re-running the baseline
// (which contains guarded ALTER statements that would error on an existing SQLite
// column) is neither needed nor safe. An empty database is a fresh install and is
// left for migrateSet to build from scratch.
func stampLegacyBaseline(database *sql.DB, drv string, ms []migrationSQL) error {
	applied, err := appliedMigrations(database)
	if err != nil {
		return err
	}
	if len(applied) > 0 {
		return nil // the bookkeeping table is already populated: not a legacy DB
	}
	if !hasBaselineTables(database, drv) {
		return nil // empty database: fresh install
	}

	now := time.Now().UTC().Format(time.RFC3339)
	for _, m := range ms {
		if !m.Baseline {
			continue
		}
		checksum := computeChecksum(m.SQLText)
		if _, ok := applied[m.Version]; ok {
			continue
		}
		if _, err := database.Exec(`INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (?, ?, ?, ?)`, m.Version, m.Name, checksum, now); err != nil {
			return fmt.Errorf("stamp legacy migration %04d_%s: %w", m.Version, m.Name, err)
		}
	}
	return nil
}

// hasBaselineTables reports whether the database already contains a core table
// (dsc_infra_info), which distinguishes a database created by the old code from an
// empty fresh install.
func hasBaselineTables(database *sql.DB, drv string) bool {
	if dialect(drv) == "mssql" {
		var n int
		return database.QueryRow(`SELECT COUNT(*) FROM sysobjects WHERE name='dsc_infra_info' AND xtype='U'`).Scan(&n) == nil && n > 0
	}
	var name string
	return database.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name='dsc_infra_info'`).Scan(&name) == nil
}

// migrateSet is the runner core, decoupled from the embedded files so it can be
// unit-tested with an inline migration set on a real (in-memory) database.
func migrateSet(database *sql.DB, drv string, ms []migrationSQL) error {
	if err := ensureMigrationsTable(database, drv); err != nil {
		return fmt.Errorf("ensure schema_migrations table: %w", err)
	}

	applied, err := appliedMigrations(database)
	if err != nil {
		return fmt.Errorf("read applied migrations: %w", err)
	}

	known := make(map[int]bool, len(ms))
	for _, m := range ms {
		known[m.Version] = true
	}
	// Refuse a database that is newer than this binary: a stored version the
	// binary does not know about means the DB was upgraded by a newer build.
	for version := range applied {
		if !known[version] {
			return fmt.Errorf("database schema version %d is newer than this binary; refusing to start (run the matching build or downgrade the database)", version)
		}
	}

	now := time.Now().UTC().Format(time.RFC3339)

	for _, m := range ms {
		checksum := computeChecksum(m.SQLText)

		if stored, ok := applied[m.Version]; ok {
			if stored != checksum {
				return fmt.Errorf("migration %04d_%s was modified after being applied (checksum changed); refusing to start — revert the migration or run `server --migrate` on a copy", m.Version, m.Name)
			}
			continue
		}

		// A migration preflight runs before the SQL for a PENDING migration only,
		// so a second migrate (or a later start-up) is a no-op: once applied, the
		// migration is skipped above and the preflight is not re-run.
		if m.Preflight != nil {
			if err := m.Preflight(database, drv); err != nil {
				return fmt.Errorf("preflight migration %04d_%s: %w", m.Version, m.Name, err)
			}
		}
		if err := execMigration(database, m.SQLText, func(tx *sql.Tx) error {
			if _, err := tx.Exec(`INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (?, ?, ?, ?)`, m.Version, m.Name, checksum, now); err != nil {
				return fmt.Errorf("record migration: %w", err)
			}
			return nil
		}); err != nil {
			return fmt.Errorf("apply migration %04d_%s: %w", m.Version, m.Name, err)
		}
	}

	return nil
}

// execMigration runs a single migration's SQL inside a transaction so a failure
// rolls back the whole migration rather than leaving the schema half-applied. record runs
// in the same transaction: a server stopped at any moment has both the changes and the line
// that says so, or neither.
func execMigration(database *sql.DB, sqlText string, record func(*sql.Tx) error) error {
	tx, err := database.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	for _, batch := range splitSQLBatches(sqlText) {
		if strings.TrimSpace(batch) == "" {
			continue
		}
		if _, err := tx.Exec(batch); err != nil {
			return err
		}
	}
	if err := record(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// splitSQLBatches splits a T-SQL script on GO directive lines (the batch
// separator). SQL Server compiles each batch independently, so a statement that
// references an object or column created by a preceding ALTER/CREATE in the same
// script ("Invalid column name") must fall in a later batch. A line is a GO
// directive when it is exactly "GO" (optionally with surrounding whitespace and
// a trailing "-- comment"), case-insensitive. Scripts without GO are returned as
// a single batch, so the SQLite migrations (no GO) behave exactly as before.
func splitSQLBatches(sqlText string) []string {
	var batches []string
	var cur strings.Builder
	for _, line := range strings.Split(sqlText, "\n") {
		trimmed := strings.TrimSpace(line)
		if i := strings.Index(trimmed, "--"); i >= 0 {
			trimmed = strings.TrimSpace(trimmed[:i])
		}
		if strings.EqualFold(trimmed, "GO") {
			batches = append(batches, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteString(line)
		cur.WriteString("\n")
	}
	batches = append(batches, cur.String())
	return batches
}

// normalizeDriver canonicalises a DBConfig.Driver value to "sqlite" or "mssql".
func normalizeDriver(driver string) string {
	switch strings.ToLower(driver) {
	case "mssql", "sqlserver":
		return "mssql"
	case "mysql", "postgres":
		// Not supported by the migration set; fall back to sqlite so the runner
		// never panics. Callers configure sqlite/mssql only.
		return "sqlite"
	default:
		return "sqlite"
	}
}

// sortedVersions returns the known migration versions in ascending order.
func sortedVersions(ms []migrationSQL) []int {
	versions := make([]int, 0, len(ms))
	for _, m := range ms {
		versions = append(versions, m.Version)
	}
	sort.Ints(versions)
	return versions
}
