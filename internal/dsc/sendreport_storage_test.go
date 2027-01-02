package dsc

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// TestSendReport_ConcurrentReportsAreAllStored sends reports from many nodes at
// once, on a database opened as the server opens it.
func TestSendReport_ConcurrentReportsAreAllStored(t *testing.T) {
	db := testutil.SetupReregServerDB(t)
	const nodes, perNode = 40, 6
	for i := 0; i < nodes; i++ {
		testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name) VALUES (?, ?)`, fmt.Sprintf("agent-%02d", i), fmt.Sprintf("node-%02d", i))
	}
	var wg sync.WaitGroup
	codes := make(chan int, nodes*perNode)
	for i := 0; i < nodes; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < perNode; j++ {
				rec := httptest.NewRecorder()
				SendReportHandler(db)(rec, sendReportRequest(fmt.Sprintf("agent-%02d", i), fmt.Sprintf("job-%02d-%02d", i, j), "Success"))
				codes <- rec.Code
			}
		}(i)
	}
	wg.Wait()
	close(codes)
	for code := range codes {
		if code != http.StatusOK {
			t.Fatalf("a report was refused with %d", code)
		}
	}
	var stored int
	if err := db.QueryRow(`SELECT COUNT(*) FROM reports`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != nodes*perNode {
		t.Fatalf("%d reports stored, want %d", stored, nodes*perNode)
	}
}

// TestSendReport_FailureIsNotAnswered200 verifies that a node is told when its
// report was not stored.
func TestSendReport_FailureIsNotAnswered200(t *testing.T) {
	for name, breakIt := range map[string]string{
		"insert refused":       `CREATE TRIGGER refuse BEFORE INSERT ON reports BEGIN SELECT RAISE(ABORT, 'refused'); END`,
		"reports unreadable":   `ALTER TABLE reports RENAME TO reports_gone`,
		"node update refused":  `CREATE TRIGGER refuse BEFORE UPDATE ON agents BEGIN SELECT RAISE(ABORT, 'refused'); END`,
		"reboot state refused": `CREATE TRIGGER refuse BEFORE UPDATE OF reboot_pending ON agents BEGIN SELECT RAISE(ABORT, 'refused'); END`,
	} {
		t.Run(name, func(t *testing.T) {
			db := testutil.SetupReregServerDB(t)
			testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name) VALUES ('agent-1', 'node-1')`)
			testutil.MustExec(t, db, breakIt)
			rec := httptest.NewRecorder()
			SendReportHandler(db)(rec, sendReportRequest("agent-1", "job-1", "Success"))
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("status = %d, want 500", rec.Code)
			}
		})
	}
}

// TestRegisterHandler_MergeKeepsRingAndMaintenance merges an ephemeral node that a
// deployment window has pinned. The ring, the pin and the maintenance follow it.
func TestRegisterHandler_MergeKeepsRingAndMaintenance(t *testing.T) {
	db := testutil.SetupReregServerDB(t)
	const newID = "33333333-4444-5555-6666-777777777777"
	testutil.SeedPersistentAgent(t, db, "old-agent", dscRegNodeName, "oldthumb", "Success", false, nil)
	testutil.MustExec(t, db, `UPDATE agents SET maintenance = 1, maintenance_reason = 'patching' WHERE agent_id = 'old-agent'`)
	testutil.MustExec(t, db, `INSERT INTO deployment_groups (id, name) VALUES (1, 'ring')`)
	testutil.MustExec(t, db, `INSERT INTO agent_group_assignments (agent_id, group_id) VALUES ('old-agent', 1)`)
	testutil.MustExec(t, db, `INSERT INTO ring_deployment_members (group_id, version, agent_id) VALUES (1, 'v1', 'old-agent')`)

	w := httptest.NewRecorder()
	RegisterHandler(db)(w, testutil.NewRegisterRequest(t, newID, testutil.ReregPayload(dscRegNodeName, "newthumb"), "test-registration-key"))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d (%s)", w.Code, w.Body.String())
	}
	var maintenance, ring, pinned int
	if err := db.QueryRow(`SELECT COALESCE(maintenance, 0),
		(SELECT COUNT(*) FROM agent_group_assignments g WHERE g.agent_id = a.agent_id),
		(SELECT COUNT(*) FROM ring_deployment_members m WHERE m.agent_id = a.agent_id)
		FROM agents a WHERE agent_id = ?`, newID).Scan(&maintenance, &ring, &pinned); err != nil {
		t.Fatalf("read the merged node: %v", err)
	}
	if maintenance != 1 || ring != 1 || pinned != 1 {
		t.Fatalf("maintenance=%d ring=%d pinned=%d, want 1 each", maintenance, ring, pinned)
	}
}
