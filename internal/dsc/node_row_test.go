package dsc

import (
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// TestLoadNodeRow_QueryCountBound verifies OPT2/F17: reading a node for a poll is
// a constant small number of queries — one on agents and one on
// agent_configurations — no matter how many configurations the node has. Before
// the refactor the same node row was read up to six times (deleted flag, state,
// node name, maintenance) plus two configuration counts.
func TestLoadNodeRow_QueryCountBound(t *testing.T) {
	ctr := &testutil.QueryCounter{}
	database := testutil.OpenCountingDB(t, ctr)
	for _, stmt := range []string{
		`CREATE TABLE agents (agent_id TEXT PRIMARY KEY, node_name TEXT, state TEXT, deleted_at TIMESTAMP NULL, maintenance INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE agent_configurations (agent_id TEXT, configuration_name TEXT, PRIMARY KEY (agent_id, configuration_name))`,
	} {
		if _, err := database.Exec(stmt); err != nil {
			t.Fatalf("create table: %v", err)
		}
	}
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, state) VALUES ('a1', 'NODE-1', 'Success')`); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	for _, name := range []string{"cfg-1", "cfg-2", "cfg-3"} {
		if _, err := database.Exec(`INSERT INTO agent_configurations (agent_id, configuration_name) VALUES ('a1', ?)`, name); err != nil {
			t.Fatalf("seed config %s: %v", name, err)
		}
	}

	// Warm up (connection setup is not part of the measured query count).
	if _, err := loadNodeRow(database, "a1"); err != nil {
		t.Fatalf("warmup loadNodeRow: %v", err)
	}
	ctr.Reset()

	nr, err := loadNodeRow(database, "a1")
	if err != nil {
		t.Fatalf("loadNodeRow: %v", err)
	}
	if n := ctr.Total(); n != 2 {
		t.Fatalf("loadNodeRow issued %d SQL queries; want exactly 2 (one agents + one agent_configurations)", n)
	}
	if nr.NodeName != "NODE-1" || nr.State != "Success" || nr.Deleted || nr.Maintenance {
		t.Fatalf("unexpected node row: %+v", nr)
	}
	if len(nr.ConfigNames) != 3 {
		t.Fatalf("expected 3 configuration names, got %v", nr.ConfigNames)
	}
}

// TestLoadNodeRow_MissingAgentReturnsError verifies OPT2/F17's fail-closed
// behaviour: a missing agent row is an error (so the caller refuses to serve a
// configuration) rather than a zero-valued struct that would look like a healthy
// node.
func TestLoadNodeRow_MissingAgentReturnsError(t *testing.T) {
	ctr := &testutil.QueryCounter{}
	database := testutil.OpenCountingDB(t, ctr)
	if _, err := database.Exec(`CREATE TABLE agents (agent_id TEXT PRIMARY KEY, node_name TEXT, state TEXT, deleted_at TIMESTAMP NULL, maintenance INTEGER NOT NULL DEFAULT 0)`); err != nil {
		t.Fatalf("create table: %v", err)
	}
	if _, err := database.Exec(`CREATE TABLE agent_configurations (agent_id TEXT, configuration_name TEXT, PRIMARY KEY (agent_id, configuration_name))`); err != nil {
		t.Fatalf("create table: %v", err)
	}
	if _, err := loadNodeRow(database, "missing"); err == nil {
		t.Fatalf("expected an error for a missing agent, got nil")
	}
}
