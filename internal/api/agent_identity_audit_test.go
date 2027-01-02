package api

import (
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/dsc"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// testutil.SetupIdentityAuditDB creates an in-memory DB with the agents and audit tables,
// and configures config.Current for the sqlite driver (required by InsertAudit).
func setupIdentityAuditDB(t *testing.T) *sql.DB {
	t.Helper()
	database := testutil.SetupAgentsDB(t)
	// testutil.SetupAgentsDB returns a :memory: DB in shared cache (cache=shared):
	// all pool connections see the same schema, so successive SELECTs (previous
	// thumbprint then collisions) stay consistent.
	if _, err := database.Exec(`CREATE TABLE audit (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_email TEXT,
		action TEXT,
		target TEXT,
		details TEXT,
		before_value TEXT,
		after_value TEXT,
		ip_address TEXT,
		created_at TIMESTAMP
	)`); err != nil {
		t.Fatalf("create audit table: %v", err)
	}
	oldAppConfig := config.Current
	config.Current = &config.AppConfig{Database: config.DBConfig{Driver: "sqlite"}}
	t.Cleanup(func() { config.Current = oldAppConfig })
	return database
}

func seedIdentityAgent(t *testing.T, database *sql.DB, agentID, nodeName, thumbprint, lastCommunication string) {
	t.Helper()
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, certificate_thumbprint, last_communication, deleted_at) VALUES (?, ?, ?, ?, NULL)`,
		agentID, nodeName, thumbprint, lastCommunication); err != nil {
		t.Fatalf("seed agent %s: %v", agentID, err)
	}
}

func countAuditRows(t *testing.T, database *sql.DB, action string) int {
	t.Helper()
	var n int
	if err := database.QueryRow(`SELECT COUNT(*) FROM audit WHERE action = ?`, action).Scan(&n); err != nil {
		t.Fatalf("count audit for %s: %v", action, err)
	}
	return n
}

func nowDBTime() string { return time.Now().UTC().Format("2006-01-02 15:04:05") }
func staleDBTime() string {
	return time.Now().UTC().Add(-time.Hour).Format("2006-01-02 15:04:05")
}

// TestDetectIdentityChange_NoCollision: a registration of a new node with a free
// name produces no overwrite or collision audit.
func TestDetectIdentityChange_NoCollision(t *testing.T) {
	database := testutil.SetupIdentityAuditDB(t)
	dsc.DetectAndAuditIdentityChange(database, "sqlite", "agent-new", "node-free", "AAA", "Initial", "10.0.0.1", true, "")
	if n := testutil.CountAuditRows(t, database, "agent.overwrite"); n != 0 {
		t.Fatalf("expected 0 overwrite audits, got %d", n)
	}
	if n := testutil.CountAuditRows(t, database, "agent.collision"); n != 0 {
		t.Fatalf("expected 0 collision audits, got %d", n)
	}
}

// TestDetectIdentityChange_FingerprintOverwrite: an existing agent (same
// agent_id) re-registers with a different thumbprint => agent.overwrite audit
// recording the old and new thumbprints.
func TestDetectIdentityChange_FingerprintOverwrite(t *testing.T) {
	database := testutil.SetupIdentityAuditDB(t)
	seedIdentityAgent(t, database, "agent-1", "node-1", "AAA", nowDBTime())
	dsc.DetectAndAuditIdentityChange(database, "sqlite", "agent-1", "node-1", "BBB", "Renewal", "10.0.0.1", false, "")

	if n := testutil.CountAuditRows(t, database, "agent.overwrite"); n != 1 {
		t.Fatalf("expected 1 overwrite audit, got %d", n)
	}
	var details, ip string
	if err := database.QueryRow(`SELECT details, ip_address FROM audit WHERE action = 'agent.overwrite'`).Scan(&details, &ip); err != nil {
		t.Fatalf("query overwrite details: %v", err)
	}
	if !strings.Contains(details, "AAA -> BBB") || !strings.Contains(details, "node-1") {
		t.Fatalf("overwrite details missing info: %q", details)
	}
	if ip != "10.0.0.1" {
		t.Fatalf("expected overwrite ip 10.0.0.1, got %q", ip)
	}
}

// TestDetectIdentityChange_SameThumbprintNoOverwrite: a re-registration that does
// not change the thumbprint must not be audited as an overwrite.
func TestDetectIdentityChange_SameThumbprintNoOverwrite(t *testing.T) {
	database := testutil.SetupIdentityAuditDB(t)
	seedIdentityAgent(t, database, "agent-1", "node-1", "AAA", nowDBTime())
	dsc.DetectAndAuditIdentityChange(database, "sqlite", "agent-1", "node-1", "AAA", "Renewal", "10.0.0.1", false, "")

	if n := testutil.CountAuditRows(t, database, "agent.overwrite"); n != 0 {
		t.Fatalf("expected 0 overwrite audits for unchanged thumbprint, got %d", n)
	}
}

// TestDetectIdentityChange_NameCollisionLive: two distinct live identities (other
// agent_id, other thumbprint) claim the same node_name within the window =>
// audit agent.collision.
func TestDetectIdentityChange_NameCollisionLive(t *testing.T) {
	database := testutil.SetupIdentityAuditDB(t)
	seedIdentityAgent(t, database, "agent-1", "node-x", "AAA", nowDBTime())
	dsc.DetectAndAuditIdentityChange(database, "sqlite", "agent-2", "node-x", "BBB", "Initial", "10.0.0.2", true, "")

	if n := testutil.CountAuditRows(t, database, "agent.collision"); n != 1 {
		t.Fatalf("expected 1 collision audit, got %d", n)
	}
	var details string
	if err := database.QueryRow(`SELECT details FROM audit WHERE action = 'agent.collision'`).Scan(&details); err != nil {
		t.Fatalf("query collision details: %v", err)
	}
	if !strings.Contains(details, "agent-1") || !strings.Contains(details, "agent-2") || !strings.Contains(details, "node-x") {
		t.Fatalf("collision details missing info: %q", details)
	}
}

// TestDetectIdentityChange_NameCollisionStale: a node_name held by an identity
// inactive longer than the window is not a collision (replacement is legitimate)
// => no agent.collision audit.
func TestDetectIdentityChange_NameCollisionStale(t *testing.T) {
	database := testutil.SetupIdentityAuditDB(t)
	seedIdentityAgent(t, database, "agent-1", "node-x", "AAA", staleDBTime())
	dsc.DetectAndAuditIdentityChange(database, "sqlite", "agent-2", "node-x", "BBB", "Initial", "10.0.0.2", true, "")

	if n := testutil.CountAuditRows(t, database, "agent.collision"); n != 0 {
		t.Fatalf("expected 0 collision audits for stale identity, got %d", n)
	}
}

// TestDetectIdentityChange_SameIdentityReenroll: the same physical identity (same
// thumbprint) re-enrolling under a new agent_id is not a collision.
func TestDetectIdentityChange_SameIdentityReenroll(t *testing.T) {
	database := testutil.SetupIdentityAuditDB(t)
	seedIdentityAgent(t, database, "agent-1", "node-x", "AAA", nowDBTime())
	dsc.DetectAndAuditIdentityChange(database, "sqlite", "agent-2", "node-x", "AAA", "Initial", "10.0.0.2", true, "")

	if n := testutil.CountAuditRows(t, database, "agent.collision"); n != 0 {
		t.Fatalf("expected 0 collision audits for same identity, got %d", n)
	}
}

// TestDetectIdentityChange_TempExcluded: a TEMP pre-enrollment of the same node
// must not be considered a name collision.
func TestDetectIdentityChange_TempExcluded(t *testing.T) {
	database := testutil.SetupIdentityAuditDB(t)
	seedIdentityAgent(t, database, "TEMP-abc", "node-x", "", nowDBTime())
	dsc.DetectAndAuditIdentityChange(database, "sqlite", "agent-2", "node-x", "BBB", "Initial", "10.0.0.2", true, "TEMP-abc")

	if n := testutil.CountAuditRows(t, database, "agent.collision"); n != 0 {
		t.Fatalf("expected 0 collision audits for TEMP migration, got %d", n)
	}
}
