package store

// F32 upgrade-matrix contract.
//
// The migration runner is the single source of truth for the schema (F26/FN3):
// 0001_initial is a "baseline" that represents the schema a pre-2.0 install
// already has, and 0002_v2_0_0 is the only 2.0.0 change. This suite proves the
// upgrade guarantees that the release depends on, on SQLite:
//
//   - schema equality: upgrading a legacy (pre-2.0) database to 2.0.0 leaves the
//     same table/column/index shape as a FRESH 2.0.0 install, so a database can
//     never end up on a different schema depending on how it was created;
//   - data preservation: seeded rows survive the upgrade (agent_ids are
//     canonicalised, the safe-upgrade defaults are applied, the db_version stamp
//     lands, and the schema_migrations bookkeeping records 0001 + 0002);
//   - idempotency: a second migrate on an upgraded database is a no-op that
//     leaves the schema and bookkeeping untouched.
//
// The MSSQL side of the same contract is exercised on a real engine in
// mssql_integration_test.go (TestMSSQL_UpgradeSchemaEqualsFresh), which runs only
// when MSSQL_TEST_PASSWORD is set (the `mssql-test` CI job).

import (
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"testing"
)

// sqliteSchemaDump returns a canonical, sorted textual dump of a SQLite
// database's structure (tables, columns, indexes). It deliberately omits data
// values, so it compares shape only — the way the F32 schema-equality assertion
// is meant to be checked. The sqlite_* internal tables are skipped, and only
// named (non-auto) indexes are included because auto-indexes have a NULL sql.
func sqliteSchemaDump(t *testing.T, db *sql.DB) string {
	t.Helper()
	var b strings.Builder

	tables, err := db.Query(`SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		t.Fatalf("dump: list tables: %v", err)
	}
	var tableNames []string
	for tables.Next() {
		var n string
		if err := tables.Scan(&n); err != nil {
			tables.Close()
			t.Fatalf("dump: scan table: %v", err)
		}
		tableNames = append(tableNames, n)
	}
	if err := tables.Err(); err != nil {
		tables.Close()
		t.Fatalf("dump: tables iter: %v", err)
	}
	tables.Close()
	sort.Strings(tableNames)

	for _, table := range tableNames {
		cols, err := db.Query(`SELECT name, type, "notnull", dflt_value, pk FROM pragma_table_info(?) ORDER BY cid`, table)
		if err != nil {
			t.Fatalf("dump: columns of %s: %v", table, err)
		}
		fmt.Fprintf(&b, "TABLE %s\n", table)
		for cols.Next() {
			var name, ctype string
			var notnull, pk int
			var dflt sql.NullString
			if err := cols.Scan(&name, &ctype, &notnull, &dflt, &pk); err != nil {
				cols.Close()
				t.Fatalf("dump: scan column %s: %v", table, err)
			}
			fmt.Fprintf(&b, "  col %s:%s notnull=%d default=%q pk=%d\n", name, ctype, notnull, dflt.String, pk)
		}
		if err := cols.Err(); err != nil {
			cols.Close()
			t.Fatalf("dump: columns iter %s: %v", table, err)
		}
		cols.Close()
	}

	idxs, err := db.Query(`SELECT name, tbl_name, sql FROM sqlite_master WHERE type='index' AND sql IS NOT NULL ORDER BY name`)
	if err != nil {
		t.Fatalf("dump: list indexes: %v", err)
	}
	for idxs.Next() {
		var name, tbl, ddl string
		if err := idxs.Scan(&name, &tbl, &ddl); err != nil {
			idxs.Close()
			t.Fatalf("dump: scan index: %v", err)
		}
		fmt.Fprintf(&b, "INDEX %s on %s: %s\n", name, tbl, ddl)
	}
	if err := idxs.Err(); err != nil {
		idxs.Close()
		t.Fatalf("dump: indexes iter: %v", err)
	}
	idxs.Close()

	return b.String()
}

// buildLegacyUpgradeDB builds a pre-2.0 database (the 0001 baseline applied
// directly, no schema_migrations bookkeeping) seeded with representative data
// that exercises the 0002 transformation, and returns it. The runner's
// compatibility step recognises it as a legacy database and upgrades it.
func buildLegacyUpgradeDB(t *testing.T) *sql.DB {
	t.Helper()
	conn := openTestSQLite(t)
	applyLegacySchema(t, conn)

	// Mixed-case agent_id → must be canonicalised by the 0002 preflight.
	mustExecUpgrade(t, conn, `INSERT INTO agents (agent_id, node_name, state) VALUES ('AbC-123', 'node-1', 'ready')`)
	// A tag and an agent_configuration referencing that agent, to prove carrier
	// tables are canonicalised together with agents.
	mustExecUpgrade(t, conn, `INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES ('AbC-123', 'env', 'prod')`)
	mustExecUpgrade(t, conn, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES ('AbC-123', 'base')`)
	// A SAML user bound with a mutable (email) NameID → must set the escape hatch.
	mustExecUpgrade(t, conn, `INSERT INTO users (first_name, last_name, email, password_hash, role, source, saml_issuer, saml_subject, saml_subject_format)
		VALUES ('A', 'B', 'a@example.test', 'x', 'user', 'saml', 'https://idp', 'bound-1', 'urn:oasis:names:tc:saml:1.1:nameid-format:emailaddress')`)
	// A config model and a module, to prove unrelated data survives.
	// (A real pre-2.0 / v1.16.0 database never had the progressive-rollout tables,
	// so there is no rollout data to seed or preserve through the upgrade.)
	mustExecUpgrade(t, conn, `INSERT INTO configuration_model (name, uploaded_by, mof_file) VALUES ('base', 'admin@example.test', x'646f63756d656e74')`)
	mustExecUpgrade(t, conn, `INSERT INTO modules (name, version, checksum, zip_blob) VALUES ('mod', '1.0.0', 'abc123', x'00')`)

	return conn
}

// buildLegacyCollisionDB builds a pre-2.0 database seeded with two agent rows
// whose agent_id values differ only by case. The 0002 preflight must refuse this
// (a case-insensitive unique index cannot be created over a database that holds
// both), leaving the database untouched.
func buildLegacyCollisionDB(t *testing.T) *sql.DB {
	t.Helper()
	conn := openTestSQLite(t)
	applyLegacySchema(t, conn)
	mustExecUpgrade(t, conn, `INSERT INTO agents (agent_id, node_name, state) VALUES ('AGENT-A', 'node-a', 'ready')`)
	mustExecUpgrade(t, conn, `INSERT INTO agents (agent_id, node_name, state) VALUES ('agent-a', 'node-a2', 'ready')`)
	return conn
}

func mustExecUpgrade(t *testing.T, db *sql.DB, query string, args ...interface{}) {
	t.Helper()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatalf("seed %q: %v", query, err)
	}
}

func countTableRows(t *testing.T, db *sql.DB, table string) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return n
}

// TestUpgrade_SchemaEqualsFresh is the core F32 assertion on SQLite: a database
// upgraded from the pre-2.0 schema must end up with the exact same table/column/
// index shape as a fresh 2.0.0 install.
func TestUpgrade_SchemaEqualsFresh(t *testing.T) {
	fresh := openTestSQLite(t)
	if err := Migrate(fresh, "sqlite"); err != nil {
		t.Fatalf("Migrate(fresh): %v", err)
	}

	upgraded := buildLegacyUpgradeDB(t)
	if err := Migrate(upgraded, "sqlite"); err != nil {
		t.Fatalf("Migrate(upgrade): %v", err)
	}

	freshDump := sqliteSchemaDump(t, fresh)
	upgradedDump := sqliteSchemaDump(t, upgraded)
	if freshDump != upgradedDump {
		t.Fatalf("upgraded schema differs from a fresh 2.0.0 install\n--- fresh ---\n%s\n--- upgraded ---\n%s", freshDump, upgradedDump)
	}
}

// TestUpgrade_PreservesDataAndDefaults exercises the 0002 data transformations on
// an upgraded database: agent_id canonicalisation across carrier tables, the
// safe-upgrade defaults (quarantine off, lax validation) and the SAML mutable
// NameID escape hatch, the db_version stamp, the schema_migrations bookkeeping
// and the new indexes — all while leaving the seeded rows intact.
func TestUpgrade_PreservesDataAndDefaults(t *testing.T) {
	db := buildLegacyUpgradeDB(t)
	if err := Migrate(db, "sqlite"); err != nil {
		t.Fatalf("Migrate(upgrade): %v", err)
	}

	// Agent_id was canonicalised (mixed case -> lower case).
	var id string
	if err := db.QueryRow(`SELECT agent_id FROM agents`).Scan(&id); err != nil {
		t.Fatalf("read canonical agent_id: %v", err)
	}
	if id != "abc-123" {
		t.Fatalf("agent_id = %q, want 'abc-123' (canonicalised)", id)
	}
	// Carrier tables were canonicalised together.
	if got := countTableRows(t, db, "agent_tags"); got != 1 {
		t.Fatalf("agent_tags rows = %d, want 1", got)
	}
	var tagAgent string
	if err := db.QueryRow(`SELECT agent_id FROM agent_tags`).Scan(&tagAgent); err != nil {
		t.Fatalf("read agent_tags.agent_id: %v", err)
	}
	if tagAgent != "abc-123" {
		t.Fatalf("agent_tags.agent_id = %q, want 'abc-123'", tagAgent)
	}

	// Safe-upgrade defaults: an agent exists -> quarantine off, lax validation.
	if got := dscSettingInt(t, db, "quarantine_enabled"); got != 0 {
		t.Fatalf("quarantine_enabled = %d, want 0 (upgrade)", got)
	}
	if got := dscSettingStr(t, db, "registration_validation_mode"); got != "lax" {
		t.Fatalf("registration_validation_mode = %q, want lax (upgrade)", got)
	}
	// Mutable SAML binding -> escape hatch set to 1.
	if got := dscSettingInt(t, db, "saml_allow_mutable_nameid"); got != 1 {
		t.Fatalf("saml_allow_mutable_nameid = %d, want 1", got)
	}

	// db_version stamp.
	var dbVersion string
	if err := db.QueryRow(`SELECT db_version FROM dsc_infra_info WHERE id = 1`).Scan(&dbVersion); err != nil {
		t.Fatalf("read db_version: %v", err)
	}
	if dbVersion != "2.0.3" {
		t.Fatalf("db_version = %q, want 2.0.3", dbVersion)
	}

	// Bookkeeping recorded 0001 and 0002.
	applied, err := appliedMigrations(db)
	if err != nil {
		t.Fatalf("appliedMigrations: %v", err)
	}
	if len(applied) != len(migrationList()) {
		t.Fatalf("schema_migrations = %v, want every version", applied)
	}

	// New indexes present.
	for _, idx := range []string{"idx_agents_agent_id_nocase", "idx_agents_node_name", "idx_cfgmodel_name_lc"} {
		var name string
		if err := db.QueryRow(`SELECT name FROM sqlite_master WHERE type='index' AND name=?`, idx).Scan(&name); err != nil {
			t.Fatalf("expected index %s to exist after upgrade: %v", idx, err)
		}
	}

	// The age of the passwords starts at the update, and nobody must change theirs (#74).
	if got := countRowsWhere(t, db, `users WHERE must_change_password = 0 AND password_changed_at >= datetime('now', '-1 hour')`); got != 1 {
		t.Fatalf("%d accounts dated from the update, want 1", got)
	}

	// Seed data survived.
	if got := countTableRows(t, db, "users"); got != 1 {
		t.Fatalf("users rows = %d, want 1", got)
	}
	// The progressive-rollout tables were created empty by the 0002 migration
	// (a real v1.16.0 database never had them), so no rollout rows survive.
	if got := countTableRows(t, db, "deployment_groups"); got != 0 {
		t.Fatalf("deployment_groups rows = %d, want 0 (created empty on upgrade)", got)
	}
	if got := countTableRows(t, db, "group_rules"); got != 0 {
		t.Fatalf("group_rules rows = %d, want 0 (created empty on upgrade)", got)
	}
	if got := countTableRows(t, db, "configuration_model"); got != 1 {
		t.Fatalf("configuration_model rows = %d, want 1", got)
	}
	if got := countTableRows(t, db, "modules"); got != 1 {
		t.Fatalf("modules rows = %d, want 1", got)
	}
}

// TestUpgrade_RefusesAgentIDCaseCollision verifies the F32 matrix contract for
// the 0002 preflight collision case: a legacy database holding two agent_id
// values differing only by case is refused with an explicit message, the
// database is left untouched (both rows intact, no canonicalisation) and the
// case-insensitive unique index is NOT created.
func TestUpgrade_RefusesAgentIDCaseCollision(t *testing.T) {
	db := buildLegacyCollisionDB(t)
	err := Migrate(db, "sqlite")
	if err == nil {
		t.Fatalf("expected a collision refusal, got nil")
	}
	if !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("error must mention refusing: %v", err)
	}

	// Both rows preserved; no canonicalisation happened.
	if got := countTableRows(t, db, "agents"); got != 2 {
		t.Fatalf("agents rows = %d, want 2 (untouched on refusal)", got)
	}
	// The case-insensitive unique index must not have been created.
	var idx int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_agents_agent_id_nocase'`).Scan(&idx); err != nil {
		t.Fatalf("query index: %v", err)
	}
	if idx != 0 {
		t.Fatalf("unique index idx_agents_agent_id_nocase must not be created on a refused migration")
	}
}

// TestUpgrade_SecondMigrateNoOp verifies that running migrate on an already
// upgraded database is a no-op: no error, no new schema (the dump is unchanged)
// and the bookkeeping still records exactly 0001 + 0002.
func TestUpgrade_SecondMigrateNoOp(t *testing.T) {
	db := buildLegacyUpgradeDB(t)
	if err := Migrate(db, "sqlite"); err != nil {
		t.Fatalf("first Migrate: %v", err)
	}
	dumpAfterFirst := sqliteSchemaDump(t, db)

	if err := Migrate(db, "sqlite"); err != nil {
		t.Fatalf("second Migrate should be a no-op, got: %v", err)
	}
	if got := sqliteSchemaDump(t, db); got != dumpAfterFirst {
		t.Fatalf("second migrate changed the schema")
	}
	applied, err := appliedMigrations(db)
	if err != nil {
		t.Fatalf("appliedMigrations: %v", err)
	}
	if len(applied) != len(migrationList()) {
		t.Fatalf("schema_migrations = %v, want no new version", applied)
	}
}

func countRowsWhere(t *testing.T, db *sql.DB, from string) (n int) {
	t.Helper()
	if err := db.QueryRow(`SELECT COUNT(*) FROM ` + from).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
