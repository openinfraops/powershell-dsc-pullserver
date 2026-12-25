package store

import (
	"database/sql"
	"strings"
	"testing"
)

// TestIndexes_ConfigModelNameAndAgentNodeName verifies OPT2/F18: the two lookups
// the server runs on the hot path use an index (EXPLAIN QUERY PLAN shows an index
// search), not a full table scan. agents(node_name) backs registration and
// name rules; configuration_model(LOWER(name)) backs the LOWER(name) = LOWER(?)
// MOF lookups.
func TestIndexes_ConfigModelNameAndAgentNodeName(t *testing.T) {
	database := openTestSQLite(t)
	stmts := []string{
		`CREATE TABLE agents (agent_id TEXT PRIMARY KEY, node_name TEXT)`,
		`CREATE INDEX idx_agents_node_name ON agents(node_name)`,
		`CREATE TABLE configuration_model (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, mof_file BLOB NOT NULL)`,
		`CREATE INDEX idx_cfgmodel_name_lc ON configuration_model(LOWER(name))`,
	}
	for _, s := range stmts {
		if _, err := database.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}

	// The config-model name lookup must be an index search.
	assertIndexSearch(t, database, `EXPLAIN QUERY PLAN SELECT mof_file FROM configuration_model WHERE LOWER(name) = LOWER(?)`, "idx_cfgmodel_name_lc")

	// The agent node-name lookup must be an index search.
	assertIndexSearch(t, database, `EXPLAIN QUERY PLAN SELECT agent_id FROM agents WHERE node_name = ?`, "idx_agents_node_name")
}

// assertIndexSearch runs an EXPLAIN QUERY PLAN and asserts its detail text
// references the expected index (i.e. the plan is an index search, not a scan).
func assertIndexSearch(t *testing.T, database *sql.DB, query, wantIndex string) {
	t.Helper()
	rows, err := database.Query(query, "x")
	if err != nil {
		t.Fatalf("explain %q: %v", query, err)
	}
	defer rows.Close()
	var details []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatalf("scan explain row: %v", err)
		}
		details = append(details, detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("explain rows: %v", err)
	}
	joined := strings.Join(details, "\n")
	if !strings.Contains(joined, wantIndex) {
		t.Fatalf("expected EXPLAIN QUERY PLAN for %q to use index %q, got:\n%s", query, wantIndex, joined)
	}
}
