package store

import (
	"database/sql"
	"reflect"
	"testing"
)

func TestCompilation_ActiveNodeBeforePreEnrolment(t *testing.T) {
	checkActiveNodeBeforePreEnrolment(t, setupRolloutDB(t), "sqlite")
}

func TestMSSQL_Compilation_ActiveNodeBeforePreEnrolment(t *testing.T) {
	checkActiveNodeBeforePreEnrolment(t, mssqlRolloutTestDB(t), "mssql")
}

// checkActiveNodeBeforePreEnrolment verifies that a complete compilation gives each name to
// one node: the active one when it exists, else the pre-enrolment (#139).
func checkActiveNodeBeforePreEnrolment(t *testing.T, db *sql.DB, driver string) {
	t.Helper()
	for _, n := range []struct{ id, name string }{
		{"a1", "WEB01"}, {"TEMP-1", "WEB01"}, // the same name
		{"a2", "Web02"}, {"TEMP-2", "WEB02"}, // the case differs
		{"a3", "WEB03"}, {"TEMP-3", "WEB03"}, // the active node is in the trash
		{"TEMP-4", "WEB04"}, // no active node
	} {
		rc3Exec(t, db, `INSERT INTO agents (agent_id, node_name) VALUES (?, ?)`, n.id, n.name)
	}
	rc3Exec(t, db, `UPDATE agents SET deleted_at = ? WHERE agent_id = 'a3'`, NowValue(driver))

	contexts, agentIDs, err := ListNodeCompilationContextsWithAgentIDs(db, driver)
	if err != nil {
		t.Fatalf("list the nodes to compile: %v", err)
	}
	names := map[string]int{}
	for _, c := range contexts {
		names[c.NodeName]++
	}
	if want := map[string]int{"WEB01": 1, "Web02": 1, "WEB03": 1, "WEB04": 1}; !reflect.DeepEqual(names, want) {
		t.Errorf("names compiled = %v, want %v", names, want)
	}
	if want := map[string]string{"web01": "a1", "web02": "a2", "web03": "TEMP-3", "web04": "TEMP-4"}; !reflect.DeepEqual(agentIDs, want) {
		t.Errorf("node of each configuration = %v, want %v", agentIDs, want)
	}
	for name, want := range map[string]bool{"WEB01": true, "WEB02": true, "WEB03": false, "WEB04": false} {
		if got, err := HasActiveNode(db, name); err != nil || got != want {
			t.Errorf("HasActiveNode(%s) = %v, %v; want %v", name, got, err, want)
		}
	}
}
