package db

import (
	"database/sql"
	"testing"

	_ "modernc.org/sqlite"
)

func agentTrashTestSchema(t *testing.T, db *sql.DB) {
	t.Helper()
	for _, stmt := range []string{
		`CREATE TABLE agents (agent_id TEXT PRIMARY KEY, node_name TEXT, needs_recompile INTEGER DEFAULT 0, deleted_at TIMESTAMP NULL, deleted_by TEXT NULL)`,
		`CREATE TABLE agent_tags (agent_id TEXT, tag_key TEXT, tag_value TEXT)`,
		`CREATE TABLE reports (agent_id TEXT, created_at TIMESTAMP)`,
		`CREATE TABLE agent_configurations (agent_id TEXT, configuration_name TEXT)`,
		`CREATE TABLE agent_ips (agent_id TEXT, ip TEXT)`,
		`CREATE TABLE node_properties (node_id TEXT, property_id INTEGER, value TEXT)`,
		`CREATE TABLE error_occurrences (
			fingerprint TEXT,
			node_id TEXT,
			first_seen TIMESTAMP,
			last_seen TIMESTAMP,
			count INTEGER DEFAULT 1,
			last_report_id INTEGER,
			PRIMARY KEY (fingerprint, node_id)
		)`,
		`INSERT INTO agents (agent_id, node_name) VALUES ('old-1', 'old-node')`,
		`INSERT INTO agents (agent_id, node_name) VALUES ('fresh-1', 'fresh-node')`,
		`INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES ('old-1', 'env', 'prod')`,
		`INSERT INTO reports (agent_id, created_at) VALUES ('old-1', CURRENT_TIMESTAMP)`,
		`INSERT INTO agent_configurations (agent_id, configuration_name) VALUES ('old-1', 'cfg')`,
		`INSERT INTO agent_ips (agent_id, ip) VALUES ('old-1', '1.2.3.4')`,
		`INSERT INTO node_properties (node_id, property_id, value) VALUES ('old-1', 1, 'v')`,
		`INSERT INTO error_occurrences (fingerprint, node_id, first_seen, last_seen, count, last_report_id) VALUES ('fp-1', 'old-1', '2026-01-01T00:00:00Z', '2026-01-10T00:00:00Z', 3, 42)`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("schema setup: %v", err)
		}
	}
}

func TestSoftDeleteAndRestoreAgent(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	agentTrashTestSchema(t, db)

	if err := SoftDeleteAgent(db, "sqlite", "fresh-1", "admin@example.com"); err != nil {
		t.Fatalf("SoftDeleteAgent: %v", err)
	}
	var deletedAt, deletedBy sql.NullString
	if err := db.QueryRow(`SELECT deleted_at, deleted_by FROM agents WHERE agent_id = 'fresh-1'`).Scan(&deletedAt, &deletedBy); err != nil {
		t.Fatal(err)
	}
	if !deletedAt.Valid {
		t.Fatalf("expected deleted_at to be set after soft delete")
	}
	if deletedBy.String != "admin@example.com" {
		t.Fatalf("expected deleted_by=admin@example.com, got %q", deletedBy.String)
	}

	if err := RestoreAgent(db, "sqlite", "fresh-1"); err != nil {
		t.Fatalf("RestoreAgent: %v", err)
	}
	var after sql.NullString
	if err := db.QueryRow(`SELECT deleted_at FROM agents WHERE agent_id = 'fresh-1'`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after.Valid {
		t.Fatalf("expected deleted_at to be NULL after restore, got %v", after)
	}
}

func TestPurgeDeletedAgentsCascadesAndKeepsFresh(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	agentTrashTestSchema(t, db)

	// old-1 is in the trash for 10 days; fresh-1 is active.
	if _, err := db.Exec(`UPDATE agents SET deleted_at = datetime('now', '-10 days') WHERE agent_id = 'old-1'`); err != nil {
		t.Fatal(err)
	}

	purged, err := PurgeDeletedAgents(db, "sqlite", 5)
	if err != nil {
		t.Fatalf("PurgeDeletedAgents: %v", err)
	}
	if purged != 1 {
		t.Fatalf("expected 1 purged agent, got %d", purged)
	}

	var count int
	_ = db.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = 'old-1'`).Scan(&count)
	if count != 0 {
		t.Fatalf("old-1 should be purged")
	}
	_ = db.QueryRow(`SELECT COUNT(*) FROM agent_tags WHERE agent_id = 'old-1'`).Scan(&count)
	if count != 0 {
		t.Fatalf("old-1 tags should be purged")
	}
	_ = db.QueryRow(`SELECT COUNT(*) FROM reports WHERE agent_id = 'old-1'`).Scan(&count)
	if count != 0 {
		t.Fatalf("old-1 reports should be purged")
	}
	_ = db.QueryRow(`SELECT COUNT(*) FROM agent_configurations WHERE agent_id = 'old-1'`).Scan(&count)
	if count != 0 {
		t.Fatalf("old-1 configurations should be purged")
	}
	_ = db.QueryRow(`SELECT COUNT(*) FROM error_occurrences WHERE node_id = 'old-1'`).Scan(&count)
	if count != 0 {
		t.Fatalf("old-1 error_occurrences should be purged (orphaned occurrence metadata must not survive the agent purge)")
	}

	// The active node is kept.
	_ = db.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = 'fresh-1'`).Scan(&count)
	if count != 1 {
		t.Fatalf("fresh-1 should remain")
	}
}

func TestPurgeAgentSingleForcePurge(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	agentTrashTestSchema(t, db)

	// Trash the fresh node (recently deleted, i.e. still within retention).
	if _, err := db.Exec(`UPDATE agents SET deleted_at = datetime('now') WHERE agent_id = 'fresh-1'`); err != nil {
		t.Fatal(err)
	}

	purged, err := PurgeAgent(db, "sqlite", "fresh-1")
	if err != nil {
		t.Fatalf("PurgeAgent: %v", err)
	}
	if !purged {
		t.Fatalf("expected a trashed node to be purged even though it is within retention")
	}
	var count int
	_ = db.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = 'fresh-1'`).Scan(&count)
	if count != 0 {
		t.Fatalf("fresh-1 should be permanently deleted")
	}
	// The active node stays.
	_ = db.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = 'old-1'`).Scan(&count)
	if count != 1 {
		t.Fatalf("old-1 (active) should remain")
	}
}

func TestPurgeAgentRefusesActiveNode(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	agentTrashTestSchema(t, db)

	// old-1 is active (deleted_at NULL); it must not be force-purged.
	purged, err := PurgeAgent(db, "sqlite", "old-1")
	if err != nil {
		t.Fatalf("PurgeAgent: %v", err)
	}
	if purged {
		t.Fatalf("an active node must not be purged")
	}
	var count int
	_ = db.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = 'old-1'`).Scan(&count)
	if count != 1 {
		t.Fatalf("old-1 (active) should remain")
	}
}

// newAgentTrashDB creates a minimal agents table for the ephemeral cleanup job
// (the columns referenced by TrashInactiveEphemeralNodes).
func newAgentTrashDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	database.SetMaxOpenConns(1)
	if _, err := database.Exec(`CREATE TABLE agents (
		agent_id TEXT PRIMARY KEY,
		node_name TEXT,
		persistent INTEGER DEFAULT 0,
		deleted_at TIMESTAMP NULL,
		deleted_by TEXT NULL,
		state TEXT,
		last_communication TIMESTAMP NULL,
		registered_at TIMESTAMP NULL
	)`); err != nil {
		t.Fatal(err)
	}
	return database
}

// TestTrashInactiveEphemeralNodes_ProtectsPreEnrollment verifies that the
// inactive-node cleanup soft-deletes only non-persistent, non-pre-enrollment
// nodes that have been inactive for the configured window. A pre-enrolled node
// (agent_id TEMP-*, state waiting_for_registration) carries an old
// last_communication and must never be deleted by this job.
func TestTrashInactiveEphemeralNodes_ProtectsPreEnrollment(t *testing.T) {
	database := newAgentTrashDB(t)
	defer database.Close()

	seed := []struct {
		id, name, state string
		persistent      int
		lastComm        string
	}{
		// Inactive ephemeral node: eligible for cleanup.
		{"a1", "ephem-01", "success", 0, "2020-01-01 00:00:00"},
		// Pre-enrolled TEMP node (old last_communication): must be protected.
		{"TEMP-abc", "pend-01", "waiting_for_registration", 0, "2020-01-01 00:00:00"},
		// Non-TEMP node still waiting for registration: must be protected.
		{"a2", "pend-02", "waiting_for_registration", 0, "2020-01-01 00:00:00"},
		// Persistent node (old last_communication): protected by persistent=0 filter.
		{"a3", "prod-01", "success", 1, "2020-01-01 00:00:00"},
		// Recent ephemeral node: not inactive, so not trashed.
		{"a4", "ephem-02", "success", 0, "now"},
	}
	for _, s := range seed {
		if s.lastComm == "now" {
			if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, state, persistent, last_communication, registered_at, deleted_at) VALUES (?, ?, ?, ?, datetime('now'), datetime('now'), NULL)`, s.id, s.name, s.state, s.persistent); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, state, persistent, last_communication, registered_at, deleted_at) VALUES (?, ?, ?, ?, ?, ?, NULL)`, s.id, s.name, s.state, s.persistent, s.lastComm, s.lastComm); err != nil {
			t.Fatal(err)
		}
	}

	trashed, err := TrashInactiveEphemeralNodes(database, "sqlite", 30)
	if err != nil {
		t.Fatal(err)
	}
	if trashed != 1 {
		t.Fatalf("expected 1 trashed node, got %d", trashed)
	}

	// The pre-enrollment TEMP node must still be present and not deleted.
	if n := countRows(t, database, `SELECT COUNT(*) FROM agents WHERE agent_id = 'TEMP-abc' AND deleted_at IS NULL`); n != 1 {
		t.Fatalf("expected TEMP-abc pre-enroll node to be preserved, got count=%d", n)
	}
	// The waiting_for_registration (non-TEMP) node must be preserved too.
	if n := countRows(t, database, `SELECT COUNT(*) FROM agents WHERE agent_id = 'a2' AND deleted_at IS NULL`); n != 1 {
		t.Fatalf("expected a2 (waiting_for_registration) to be preserved, got count=%d", n)
	}
	// The persistent node must be preserved.
	if n := countRows(t, database, `SELECT COUNT(*) FROM agents WHERE agent_id = 'a3' AND deleted_at IS NULL`); n != 1 {
		t.Fatalf("expected a3 (persistent) to be preserved, got count=%d", n)
	}
	// The recent ephemeral node must be preserved.
	if n := countRows(t, database, `SELECT COUNT(*) FROM agents WHERE agent_id = 'a4' AND deleted_at IS NULL`); n != 1 {
		t.Fatalf("expected a4 (recent) to be preserved, got count=%d", n)
	}
	// The inactive ephemeral node must be trashed.
	if n := countRows(t, database, `SELECT COUNT(*) FROM agents WHERE agent_id = 'a1' AND deleted_at IS NOT NULL`); n != 1 {
		t.Fatalf("expected a1 to be trashed, got count=%d", n)
	}
}

func countRows(t *testing.T, database *sql.DB, query string) int {
	t.Helper()
	var n int
	if err := database.QueryRow(query).Scan(&n); err != nil {
		t.Fatalf("count query %q: %v", query, err)
	}
	return n
}
