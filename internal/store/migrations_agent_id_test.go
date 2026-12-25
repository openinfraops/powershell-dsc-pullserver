package store

import (
	"database/sql"
	"strings"
	"testing"
)

// newAgentIDPreflightDB builds the agent id carrier tables plus the audit
// table with the minimal columns the preflight touches.
func newAgentIDPreflightDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	database.SetMaxOpenConns(1)
	for _, stmt := range []string{
		`CREATE TABLE agents (agent_id TEXT PRIMARY KEY, node_name TEXT)`,
		`CREATE TABLE agent_configurations (agent_id TEXT)`,
		`CREATE TABLE agent_group_assignments (agent_id TEXT)`,
		`CREATE TABLE agent_ips (agent_id TEXT)`,
		`CREATE TABLE agent_tags (agent_id TEXT)`,
		`CREATE TABLE drift_events (agent_id TEXT)`,
		`CREATE TABLE drift_state (agent_id TEXT)`,
		`CREATE TABLE reports (agent_id TEXT)`,
		`CREATE TABLE node_properties (node_id TEXT)`,
		`CREATE TABLE error_occurrences (node_id TEXT)`,
		`CREATE TABLE audit (id INTEGER PRIMARY KEY AUTOINCREMENT, user_email TEXT, action TEXT, target TEXT, details TEXT, before_value TEXT, after_value TEXT, ip_address TEXT, created_at TIMESTAMP)`,
	} {
		if _, err := database.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	return database
}

// TestPreflightAgentIDCanonicalises verifies the 0002 preflight rewrites
// mixed-case / braced agent_id values across all carrier tables in one
// transaction and records an agent.id_canonicalised audit entry.
func TestPreflightAgentIDCanonicalises(t *testing.T) {
	database := newAgentIDPreflightDB(t)
	for _, stmt := range []string{
		`INSERT INTO agents (agent_id, node_name) VALUES ('AGENT-A', 'node-a')`,
		`INSERT INTO agents (agent_id, node_name) VALUES ('agent-b', 'node-b')`,
		`INSERT INTO agent_tags (agent_id) VALUES ('AGENT-A')`,
		`INSERT INTO agent_configurations (agent_id) VALUES ('AGENT-A')`,
		`INSERT INTO agent_group_assignments (agent_id) VALUES ('AGENT-A')`,
		`INSERT INTO agent_ips (agent_id) VALUES ('AGENT-A')`,
		`INSERT INTO drift_events (agent_id) VALUES ('AGENT-A')`,
		`INSERT INTO drift_state (agent_id) VALUES ('AGENT-A')`,
		`INSERT INTO reports (agent_id) VALUES ('AGENT-A')`,
		`INSERT INTO node_properties (node_id) VALUES ('AGENT-A')`,
		`INSERT INTO error_occurrences (node_id) VALUES ('AGENT-A')`,
	} {
		if _, err := database.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}

	if err := preflightAgentIDCanonicalisation(database, "sqlite"); err != nil {
		t.Fatalf("preflight: %v", err)
	}

	var got string
	if err := database.QueryRow(`SELECT agent_id FROM agents WHERE node_name = 'node-a'`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "agent-a" {
		t.Fatalf("agents.agent_id = %q, want canonical lower-case 'agent-a'", got)
	}

	// Every carrier table must have been rewritten.
	for _, c := range agentIDCarriers {
		table := c.table
		if table == "agents" {
			continue
		}
		var n int
		if err := database.QueryRow(`SELECT COUNT(*) FROM ` + table + ` WHERE ` + c.column + ` = 'agent-a'`).Scan(&n); err != nil {
			t.Fatalf("query %s: %v", table, err)
		}
		if n != 1 {
			t.Fatalf("%s: %d rows for canonical 'agent-a', want 1", table, n)
		}
	}

	var audited int
	if err := database.QueryRow(`SELECT COUNT(*) FROM audit WHERE action = 'agent.id_canonicalised' AND before_value = 'AGENT-A' AND after_value = 'agent-a'`).Scan(&audited); err != nil {
		t.Fatal(err)
	}
	if audited != 1 {
		t.Fatalf("expected 1 agent.id_canonicalised audit entry, got %d", audited)
	}
}

// TestPreflightAgentIDCollisionRefused verifies the preflight refuses a
// case-insensitive duplicate with an explicit message and leaves the database
// untouched (never auto-merges).
func TestPreflightAgentIDCollisionRefused(t *testing.T) {
	database := newAgentIDPreflightDB(t)
	for _, stmt := range []string{
		`INSERT INTO agents (agent_id, node_name) VALUES ('AGENT-A', 'node-a')`,
		`INSERT INTO agents (agent_id, node_name) VALUES ('agent-a', 'node-a2')`,
	} {
		if _, err := database.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}

	err := preflightAgentIDCanonicalisation(database, "sqlite")
	if err == nil {
		t.Fatalf("expected collision refusal, got nil")
	}
	if !strings.Contains(err.Error(), "refusing") || !strings.Contains(err.Error(), "agent-a") {
		t.Fatalf("error must name the colliding id and refuse: %v", err)
	}

	// Database untouched: both rows still present, no canonicalisation happened.
	var n int
	if err := database.QueryRow(`SELECT COUNT(*) FROM agents`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("expected both original rows preserved, got %d", n)
	}
	var audited int
	if err := database.QueryRow(`SELECT COUNT(*) FROM audit`).Scan(&audited); err != nil {
		t.Fatal(err)
	}
	if audited != 0 {
		t.Fatalf("expected no audit entries on refusal, got %d", audited)
	}
}

// TestPreflightAgentIDSecondRunIsNoOp verifies a second preflight (the runner only
// runs it for a PENDING migration, so this simulates the already-applied case
// where nothing should change) is a no-op.
func TestPreflightAgentIDSecondRunIsNoOp(t *testing.T) {
	database := newAgentIDPreflightDB(t)
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name) VALUES ('AGENT-A', 'node-a')`); err != nil {
		t.Fatal(err)
	}

	if err := preflightAgentIDCanonicalisation(database, "sqlite"); err != nil {
		t.Fatalf("first preflight: %v", err)
	}
	// Second run: no change, no extra audit.
	if err := preflightAgentIDCanonicalisation(database, "sqlite"); err != nil {
		t.Fatalf("second preflight: %v", err)
	}
	var audited int
	if err := database.QueryRow(`SELECT COUNT(*) FROM audit`).Scan(&audited); err != nil {
		t.Fatal(err)
	}
	if audited != 1 {
		t.Fatalf("expected exactly 1 audit entry after two runs, got %d", audited)
	}
}

// migrateSchemaOnly applies migration 0001 (the full schema) so a test can seed
// data before the 0002 preflight runs.
func migrateSchemaOnly(t *testing.T, database *sql.DB) {
	t.Helper()
	all, err := loadMigrations("sqlite")
	if err != nil {
		t.Fatal(err)
	}
	if err := migrateSet(database, "sqlite", all[:1]); err != nil {
		t.Fatalf("apply schema migration: %v", err)
	}
}

// TestMigrateCanonicalisesAgentID verifies the end-to-end upgrade path: a database
// holding mixed-case agent_id values upgrades cleanly (canonicalised + unique
// index created) and a second migrate is a no-op.
func TestMigrateCanonicalisesAgentID(t *testing.T) {
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	database.SetMaxOpenConns(1)

	migrateSchemaOnly(t, database)
	for _, stmt := range []string{
		`INSERT INTO agents (agent_id, node_name) VALUES ('AGENT-A', 'node-a')`,
		`INSERT INTO agents (agent_id, node_name) VALUES ('agent-b', 'node-b')`,
	} {
		if _, err := database.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}

	if err := Migrate(database, "sqlite"); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	var got string
	if err := database.QueryRow(`SELECT agent_id FROM agents WHERE node_name = 'node-a'`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "agent-a" {
		t.Fatalf("agent_id = %q, want canonical 'agent-a'", got)
	}

	// The unique index must now exist.
	var idx int
	if err := database.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_agents_agent_id_nocase'`).Scan(&idx); err != nil {
		t.Fatal(err)
	}
	if idx != 1 {
		t.Fatalf("unique index idx_agents_agent_id_nocase not created")
	}

	// Second run is a no-op.
	if err := Migrate(database, "sqlite"); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
}

// TestMigrateRefusesAgentIDCollision verifies the end-to-end upgrade path refuses
// (with an explicit message) a database that holds two agent_id values differing
// only by case, and leaves it untouched.
func TestMigrateRefusesAgentIDCollision(t *testing.T) {
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	database.SetMaxOpenConns(1)

	migrateSchemaOnly(t, database)
	for _, stmt := range []string{
		`INSERT INTO agents (agent_id, node_name) VALUES ('AGENT-A', 'node-a')`,
		`INSERT INTO agents (agent_id, node_name) VALUES ('agent-a', 'node-a2')`,
	} {
		if _, err := database.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}

	err = Migrate(database, "sqlite")
	if err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("expected a refusal error, got: %v", err)
	}

	var n int
	if err := database.QueryRow(`SELECT COUNT(*) FROM agents`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("expected both rows preserved, got %d", n)
	}
	// The unique index must NOT have been created.
	var idx int
	if err := database.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_agents_agent_id_nocase'`).Scan(&idx); err != nil {
		t.Fatal(err)
	}
	if idx != 0 {
		t.Fatalf("unique index must not be created on a refused migration")
	}
}
