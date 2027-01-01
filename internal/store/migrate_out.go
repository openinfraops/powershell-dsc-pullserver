package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

// This file implements two out-of-band migration helpers used when an operator
// (a DBA) cannot grant the application account DDL rights:
//
//   - `go-dsc-pull migrate --out <file.sql>` writes a single SQL script that a
//     DBA can play with sqlcmd/sqlite3 to apply the pending migrations by hand.
//     It refuses to generate the file when the data would block the migration
//     (agent_id values that collide by case, or that are not already canonical),
//     because the runner's Go preflight (preflightAgentIDCanonicalisation) cannot
//     be re-expressed safely in SQL.
//   - `go-dsc-pull migrate --check` prints a read-only readiness report (see
//     migrate_check.go) so an operator can validate an upgrade before touching
//     the database.
//
// The generated script reuses the exact checksums the runner computes
// (computeChecksum) and records each migration in schema_migrations, so the
// server recognises the database as migrated at start-up and does not re-run it.
// The body (everything after the header) is byte-for-byte deterministic: the only
// wall-clock value, the generation date, lives in the header OUTSIDE the hashed
// part (migrationScriptAppliedAt is a fixed placeholder inside the body).

// migrationScriptAppliedAt is the deterministic value written into the
// schema_migrations.applied_at column of a generated script. It is not a real
// timestamp: the runner only reads version and checksum to decide whether a
// migration is applied, so a fixed placeholder keeps the checksummed body
// deterministic (the spec forbids a wall-clock timestamp inside the hashed part).
const migrationScriptAppliedAt = "1970-01-01T00:00:00Z"

// MigrationOut is one pending migration as it appears in a generated --out script.
type MigrationOut struct {
	Version  int
	Name     string
	Checksum string
	SQLText  string
}

// MigrationScript is the deterministic, checksummed content of a --out file
// (everything after the header).
type MigrationScript struct {
	SourceVersion string
	TargetVersion string
	Engine        string
	Driver        string
	Body          string
	Migrations    []MigrationOut
}

// agentIDBlockers inspects the agents table and returns the agent_id values that
// would prevent a migration: values that collide by case (the same canonical form
// seen with two distinct stored forms) and values that are not already canonical
// (not lower-case / still braced). It uses the same canonicalisation as the
// runner's preflight so --out never re-implements it in SQL. An empty agents
// table (a fresh install) has no blockers.
func agentIDBlockers(database *sql.DB, drv string) (collisions []string, nonCanonical []string, err error) {
	if !tableExists(database, drv, "agents") {
		return nil, nil, nil
	}
	rows, err := database.Query(`SELECT agent_id FROM agents WHERE agent_id IS NOT NULL AND agent_id <> ''`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()

	seen := make(map[string]string) // canonical -> first-seen original
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, nil, err
		}
		canon := canonicalAgentID(id)
		if id != canon {
			nonCanonical = append(nonCanonical, id)
		}
		first, ok := seen[canon]
		if !ok {
			seen[canon] = id
			continue
		}
		if first != id {
			collisions = append(collisions, canon)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	sort.Strings(collisions)
	sort.Strings(nonCanonical)
	return collisions, nonCanonical, nil
}

// migrationTargetVersion extracts the db_version the highest migration stamps
// (e.g. "2.0.0"). It is the version the schema ends up at after the script runs,
// so a candidate release shares the schema of the final release.
func migrationTargetVersion(ms []migrationSQL) string {
	if len(ms) == 0 {
		return ""
	}
	re := regexp.MustCompile(`(?i)db_version\s*=\s*'([^']+)'`)
	matches := re.FindAllStringSubmatch(ms[len(ms)-1].SQLText, -1)
	if len(matches) == 0 {
		return ""
	}
	return matches[len(matches)-1][1]
}

// effectiveApplied returns the version -> checksum map of migrations the runner
// would consider already applied, mirroring the runner's baseline compatibility
// step. A database that predates schema_migrations but has the baseline tables (a
// pre-2.0 install) has its baseline migrations stamped as applied, so a generated
// --out script never re-runs them. An empty database has nothing applied.
func effectiveApplied(database *sql.DB, drv string, ms []migrationSQL) (map[int]string, error) {
	applied := map[int]string{}
	if tableExists(database, drv, "schema_migrations") {
		a, err := appliedMigrations(database)
		if err != nil {
			return nil, err
		}
		applied = a
	}
	if len(applied) == 0 && hasBaselineTables(database, drv) {
		for _, m := range ms {
			if m.Baseline {
				applied[m.Version] = computeChecksum(m.SQLText)
			}
		}
	}
	return applied, nil
}

// precheckSQL returns the SQL pre-check that aborts the script (RAISERROR on SQL
// Server, a deliberately failing statement on SQLite) when two agent_id values
// differ only by case, which would make the case-insensitive unique index fail
// mid-script. When the agents table does not exist (a fresh install) it returns an
// explanatory comment instead, since there is nothing to check.
func precheckSQL(drv string, hasAgents bool) string {
	if !hasAgents {
		return "-- Pre-check: no agents table yet (fresh install); nothing to validate.\n"
	}
	if IsMSSQL(drv) {
		return "-- Pre-check: abort if two agent_id values differ only by case, so the\n" +
			"-- case-insensitive unique index is not created halfway through a migrated\n" +
			"-- database. The Go preflight refuses to generate the file for this case, so\n" +
			"-- this is a defensive guard against data changing between generation and\n" +
			"-- application. Run sqlcmd with -b to halt on the first error.\n" +
			"IF EXISTS (SELECT COUNT(*) FROM agents GROUP BY LOWER(agent_id) HAVING COUNT(*) > 1)\n" +
			"BEGIN\n" +
			"    RAISERROR('Migration pre-check failed: agent_id values differ only by case.', 16, 1);\n" +
			"END\n" +
			"GO\n"
	}
	return "-- Pre-check: abort if two agent_id values differ only by case, so the\n" +
		"-- case-insensitive unique index is not created halfway through a migrated\n" +
		"-- database. The Go preflight refuses to generate the file for this case, so\n" +
		"-- this is a defensive guard against data changing between generation and\n" +
		"-- application. Run sqlite3 with `.bail on` to halt on the first error. The\n" +
		"-- CHECK(ok = 0) constraint fails when a colliding pair is present.\n" +
		"CREATE TEMP TABLE IF NOT EXISTS __migrate_precheck (ok INTEGER NOT NULL CHECK (ok = 0));\n" +
		"INSERT INTO __migrate_precheck\n" +
		"SELECT 1\n" +
		"WHERE EXISTS (SELECT COUNT(*) FROM agents GROUP BY LOWER(agent_id) HAVING COUNT(*) > 1);\n" +
		"DROP TABLE __migrate_precheck;\n"
}

// BuildMigrationScript computes the deterministic migration script body (the
// pre-check, the schema_migrations table, and every pending migration followed by
// its schema_migrations INSERT). It refuses to build when the data would block the
// migration, mirroring the runner's preflight.
func BuildMigrationScript(database *sql.DB, driver string) (*MigrationScript, error) {
	drv := normalizeDriver(driver)
	ms, err := loadMigrations(drv)
	if err != nil {
		return nil, err
	}

	collisions, nonCanonical, err := agentIDBlockers(database, drv)
	if err != nil {
		return nil, fmt.Errorf("inspect agent_id values: %w", err)
	}
	if len(collisions) > 0 {
		return nil, fmt.Errorf("refusing to generate a migration script: the database holds agent_id values that differ only by case (colliding canonical forms: %s); keep the most recently seen row and delete or merge the others, then re-run `go-dsc-pull migrate`", strings.Join(collisions, ", "))
	}
	if len(nonCanonical) > 0 {
		return nil, fmt.Errorf("refusing to generate a migration script: agent_id values are not canonical (not lower-case / still braced), e.g. %s; run `go-dsc-pull migrate` first to canonicalise them, or fix the data", strings.Join(nonCanonical, ", "))
	}

	engine := "SQLite"
	if IsMSSQL(drv) {
		engine = "SQL Server"
	}
	src := readDBVersion(database)
	if src == "" {
		src = "(none)"
	}

	// The runner treats a database that predates schema_migrations but has the
	// baseline tables as a "legacy" install: it records the baseline migrations as
	// already applied (they were built by the old schema+ensure code) and applies
	// only the migrations after them. The generated script must do the same or a
	// DBA-run script would leave schema_migrations different from a normal
	// `migrate` (and the server would then re-run the baseline).
	recorded := map[int]string{}
	if tableExists(database, drv, "schema_migrations") {
		recorded, err = appliedMigrations(database)
		if err != nil {
			return nil, err
		}
	}
	legacyBaseline := len(recorded) == 0 && hasBaselineTables(database, drv)

	hasAgents := tableExists(database, drv, "agents")
	isMSSQL := IsMSSQL(drv)
	// On SQL Server a CREATE TABLE is compiled per batch, so an object must be
	// created in an earlier batch than the statement that uses it. Emit a GO after
	// the schema_migrations DDL and after every bookkeeping INSERT so each is its
	// own batch; on SQLite statements are separated by `;` only.
	ddlSep := "\n\n"
	insertSep := "\n\n"
	if isMSSQL {
		ddlSep = "\nGO\n"
		insertSep = "\nGO\n"
	}

	var body strings.Builder
	if isMSSQL {
		// sqlcmd turns it off, and SQL Server then refuses the index of 0002 on a computed
		// column, and every later change of its table.
		body.WriteString("SET QUOTED_IDENTIFIER ON;\nGO\n")
	}
	body.WriteString(precheckSQL(drv, hasAgents))
	body.WriteString("\n")
	// The runner creates schema_migrations before applying anything; a DBA-run
	// script must do the same or the bookkeeping INSERTs below would fail.
	body.WriteString(schemaMigrationsTableDDL(drv))
	body.WriteString(";" + ddlSep)

	out := make([]MigrationOut, 0, len(ms))
	for _, m := range ms {
		checksum := computeChecksum(m.SQLText)
		if _, ok := recorded[m.Version]; ok {
			continue // already recorded in the database; not part of the script
		}
		if legacyBaseline && m.Baseline {
			// The baseline is already built into a legacy database. Record it as
			// applied WITHOUT re-running its (guarded) SQL, exactly like the
			// runner's compatibility step — re-running it would error on columns
			// it does not guard.
			fmt.Fprintf(&body, "-- Baseline migration %04d_%s is already present (legacy database); recording it as applied.\n", m.Version, m.Name)
			fmt.Fprintf(&body, "INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (%d, '%s', '%s', '%s');",
				m.Version, m.Name, checksum, migrationScriptAppliedAt)
			body.WriteString(insertSep)
			continue
		}
		// A pending migration: emit its SQL in its own transaction (the same
		// guarantee the runner gives via execMigration), with the bookkeeping row
		// and the exact checksum the runner computes. On SQL Server the batch
		// separators inside the migration are preserved and the transaction spans
		// them (sqlcmd keeps the session, like the runner's single transaction).
		fmt.Fprintf(&body, "-- ============================================================================\n")
		fmt.Fprintf(&body, "-- Migration %04d_%s\n", m.Version, m.Name)
		fmt.Fprintf(&body, "-- ============================================================================\n")
		begin, batchEnd, commit := "BEGIN;\n", "\n", "\nCOMMIT;\n\n"
		if isMSSQL {
			begin, batchEnd, commit = "BEGIN TRANSACTION;\n", "\nGO\n", "\nCOMMIT TRANSACTION;\nGO\n"
		}
		body.WriteString(begin)
		body.WriteString(strings.TrimRight(m.SQLText, "\n"))
		// The bookkeeping row is written before the COMMIT, as the runner does: a script stopped
		// at any moment leaves both the changes and the row, or neither.
		body.WriteString(batchEnd)
		fmt.Fprintf(&body, "INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (%d, '%s', '%s', '%s');",
			m.Version, m.Name, checksum, migrationScriptAppliedAt)
		body.WriteString(commit)
		out = append(out, MigrationOut{Version: m.Version, Name: m.Name, Checksum: checksum, SQLText: m.SQLText})
	}

	return &MigrationScript{
		SourceVersion: src,
		TargetVersion: migrationTargetVersion(ms),
		Engine:        engine,
		Driver:        drv,
		Body:          body.String(),
		Migrations:    out,
	}, nil
}

// WriteMigrationScript builds a migration script and writes it to outPath. The
// header carries the generation date and the SHA-256 of the body; the body itself
// is deterministic (same database state and binary give a byte-identical body).
func WriteMigrationScript(database *sql.DB, driver, outPath string) error {
	script, err := BuildMigrationScript(database, driver)
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(script.Body))
	header := fmt.Sprintf("-- go-dsc-pull migration script (generated by `go-dsc-pull migrate --out`)\n"+
		"-- Source version: %s\n-- Target version: %s\n-- Engine: %s\n"+
		"-- Generated: %s\n-- SHA-256 of body: %s\n\n",
		script.SourceVersion, script.TargetVersion, script.Engine,
		time.Now().UTC().Format(time.RFC3339), hex.EncodeToString(sum[:]))
	return os.WriteFile(outPath, []byte(header+script.Body), 0o644)
}

// tableExists reports whether a table exists in the database, per dialect.
func tableExists(database *sql.DB, drv, name string) bool {
	var n int
	if IsMSSQL(drv) {
		if err := database.QueryRow(`SELECT COUNT(*) FROM sysobjects WHERE name = ? AND xtype = 'U'`, name).Scan(&n); err != nil {
			return false
		}
		return n > 0
	}
	var tbl string
	return database.QueryRow(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?`, name).Scan(&tbl) == nil
}
