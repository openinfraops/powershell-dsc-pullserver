package store

import (
	"bytes"
	"database/sql"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
)

func TestCompilation_ActiveNodeBeforePreEnrolment(t *testing.T) {
	checkActiveNodeBeforePreEnrolment(t, setupRolloutDB(t), "sqlite")
}

func TestMSSQL_Compilation_ActiveNodeBeforePreEnrolment(t *testing.T) {
	checkActiveNodeBeforePreEnrolment(t, mssqlRolloutTestDB(t), "mssql")
}

// A script can pre-enrol thousands of nodes: they must not fill the log.
func TestCompilation_OneLineForThePreEnrolmentsLeftOut(t *testing.T) {
	db := setupRolloutDB(t)
	for i := range 12 {
		name := fmt.Sprintf("SRV%02d", i)
		rc3Exec(t, db, `INSERT INTO agents (agent_id, node_name) VALUES (?, ?), (?, ?)`, "a-"+name, name, "TEMP-"+name, name)
	}
	var log bytes.Buffer
	previous := logs.CurrentSlog()
	logs.SetSlog(slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { logs.SetSlog(previous) })

	if _, _, err := ListNodeCompilationContextsWithAgentIDs(db, "sqlite"); err != nil {
		t.Fatalf("list the nodes to compile: %v", err)
	}
	out := log.String()
	if n := strings.Count(out, "\n"); n != 1 {
		t.Errorf("%d lines in the log, want 1:\n%s", n, out)
	}
	for text, want := range map[string]bool{"12 pre-enrolment(s) not compiled": true, "SRV00": true, "SRV09, ...": true, "SRV10": false} {
		if strings.Contains(out, text) != want {
			t.Errorf("%q in the log = %v, want %v:\n%s", text, !want, want, out)
		}
	}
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
