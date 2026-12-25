package store

import (
	"database/sql"
	"reflect"
	"testing"
)

func TestListNodeCompilationContextsUsesPropertyValues(t *testing.T) {
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	database.SetMaxOpenConns(1)

	for _, statement := range []string{
		`CREATE TABLE agents (agent_id TEXT PRIMARY KEY, node_name TEXT NOT NULL, deleted_at TIMESTAMP NULL, certificate_thumbprint TEXT, certificate_der TEXT)`,
		`CREATE TABLE agent_tags (agent_id TEXT NOT NULL, tag_key TEXT NOT NULL, tag_value TEXT NOT NULL)`,
		`CREATE TABLE properties (id INTEGER PRIMARY KEY, name TEXT NOT NULL)`,
		`CREATE TABLE node_properties (node_id TEXT NOT NULL, property_id INTEGER NOT NULL, value TEXT)`,
		`INSERT INTO agents (agent_id, node_name) VALUES ('agent-1', 'node-1')`,
		`INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES ('agent-1', 'os', 'windows')`,
		`INSERT INTO properties (id, name) VALUES (7, 'OS')`,
		`INSERT INTO node_properties (node_id, property_id, value) VALUES ('agent-1', 7, '7')`,
	} {
		if _, err := database.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}

	contexts, agentIDs, err := ListNodeCompilationContextsWithAgentIDs(database, "sqlite")
	if err != nil {
		t.Fatal(err)
	}
	if len(contexts) != 1 {
		t.Fatalf("got %d compilation contexts, want 1", len(contexts))
	}
	if got := contexts[0].Tags["OS"]; !reflect.DeepEqual(got, []string{"windows"}) {
		t.Fatalf("OS tag = %#v, want [windows] to take precedence over property ID", got)
	}
	if got := agentIDs["node-1"]; got != "agent-1" {
		t.Fatalf("agent ID = %q, want agent-1", got)
	}
}

// TestListNodeCompilationContextsRefusesUnsafeNodeName verifies SEC2/F5 (R7)
// end-to-end at the compile-selection boundary: an agent whose node_name is not a
// safe filesystem path (here a traversal) is SKIPPED — the whole run is not
// aborted — and a compile.node_name_refused audit is written, so the unsafe name
// never reaches Compile-Configurations.ps1.
func TestListNodeCompilationContextsRefusesUnsafeNodeName(t *testing.T) {
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	database.SetMaxOpenConns(1)

	for _, statement := range []string{
		`CREATE TABLE agents (agent_id TEXT PRIMARY KEY, node_name TEXT NOT NULL, deleted_at TIMESTAMP NULL, certificate_thumbprint TEXT, certificate_der TEXT)`,
		`CREATE TABLE agent_tags (agent_id TEXT NOT NULL, tag_key TEXT NOT NULL, tag_value TEXT NOT NULL)`,
		`CREATE TABLE properties (id INTEGER PRIMARY KEY, name TEXT NOT NULL)`,
		`CREATE TABLE node_properties (node_id TEXT NOT NULL, property_id INTEGER NOT NULL, value TEXT)`,
		`CREATE TABLE audit (id INTEGER PRIMARY KEY AUTOINCREMENT, user_email TEXT, action TEXT, target TEXT, details TEXT, before_value TEXT, after_value TEXT, ip_address TEXT, created_at TIMESTAMP)`,
		`INSERT INTO agents (agent_id, node_name) VALUES ('agent-1', 'node-1')`,
		`INSERT INTO agents (agent_id, node_name) VALUES ('agent-2', 'node-2')`,
		// Traversal name that would escape the compiler output directory.
		`INSERT INTO agents (agent_id, node_name) VALUES ('agent-3', '..\..\x')`,
	} {
		if _, err := database.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}

	contexts, agentIDs, err := ListNodeCompilationContextsWithAgentIDs(database, "sqlite")
	if err != nil {
		t.Fatal(err)
	}
	if len(contexts) != 2 {
		t.Fatalf("got %d compilation contexts, want 2 (unsafe node must be skipped)", len(contexts))
	}
	if _, ok := agentIDs[`..\..\x`]; ok {
		t.Fatalf("unsafe node name must not be mapped to an agent id")
	}

	var refused int
	if err := database.QueryRow(`SELECT COUNT(*) FROM audit WHERE action = 'compile.node_name_refused'`).Scan(&refused); err != nil {
		t.Fatal(err)
	}
	if refused != 1 {
		t.Fatalf("got %d compile.node_name_refused audit entries, want 1", refused)
	}
}
