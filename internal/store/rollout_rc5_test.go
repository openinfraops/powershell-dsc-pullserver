package store

import (
	"database/sql"
	"errors"
	"testing"
)

// A ring that froze by itself must let the failed node try again the version it
// already received, and only that node.
func TestAutoFrozenRingLetsTheFailedNodeRetry(t *testing.T) {
	db, _, v1 := ringLab(t, "automatic")
	labNode(t, db, "r3", "rec", "", "pending_apply")
	tick(t, db)
	if err := SetAgentServedConfig(db, "sqlite", "r3", "cfg", v1); err != nil {
		t.Fatal(err)
	}
	mustExecStore(t, db, `UPDATE agents SET state = 'Failure', has_error_last_report = 1 WHERE agent_id = 'r3'`)
	tick(t, db)
	if g, _ := GetGroupGate(db, 1); g.State != GateStateFrozen {
		t.Fatalf("state = %s, want an automatic freeze", g.State)
	}
	wantServed(t, db, "r3", true)
	wantServed(t, db, "r1", false)
	wantServed(t, db, "p1", false)

	// The explicit stops still apply to every node.
	if err := SetGroupDeploymentPaused(db, "sqlite", true); err != nil {
		t.Fatal(err)
	}
	wantServed(t, db, "r3", false)
	if err := SetGroupDeploymentPaused(db, "sqlite", false); err != nil {
		t.Fatal(err)
	}
	if err := FreezeGroupGate(db, "sqlite", 1, "admin", "stop"); err != nil {
		t.Fatal(err)
	}
	wantServed(t, db, "r3", false)
	if err := UnfreezeGroupGate(db, "sqlite", 1, "admin", "go"); err != nil {
		t.Fatal(err)
	}
	wantServed(t, db, "r3", true)

	// Another version is not a retry.
	mustExecStore(t, db, `UPDATE agents SET served_config_checksum = 'OLD' WHERE agent_id = 'r3'`)
	wantServed(t, db, "r3", false)
	mustExecStore(t, db, `UPDATE agents SET served_config_checksum = ? WHERE agent_id = 'r3'`, v1)

	// The retry succeeds: the ring opens again by itself.
	mustExecStore(t, db, `UPDATE agents SET state = 'Success', has_error_last_report = 0, applied_config_checksum = ? WHERE agent_id = 'r3'`, v1)
	tick(t, db)
	wantServed(t, db, "r1", true)
	wantServed(t, db, "p1", true)
}

// approvedProd is ringLab with the manual ring "prod" approved.
func approvedProd(t *testing.T) *sql.DB {
	t.Helper()
	db, _, _ := ringLab(t, "manual")
	tick(t, db)
	if err := ApproveGroupGate(db, "sqlite", 2, "admin", "go"); err != nil {
		t.Fatal(err)
	}
	tick(t, db)
	wantServed(t, db, "p1", true)
	return db
}

func joinProd(t *testing.T, db *sql.DB, id, config string) {
	t.Helper()
	rolloutSeedAgent(t, db, id, "NODE-"+id, config, "", "pending_apply")
	mustExecStore(t, db, `INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES (?, 'env', 'prod')`, id)
	tick(t, db)
}

func TestApprovalSurvivesNodesThatJoinOrLeave(t *testing.T) {
	db := approvedProd(t)
	seedConfig(t, db, "own", "own-v1")
	joinProd(t, db, "p3", "own")
	wantServed(t, db, "p1", true)
	wantServed(t, db, "p3", true)
	mustExecStore(t, db, `DELETE FROM agent_tags WHERE agent_id = 'p2'`)
	mustExecStore(t, db, `UPDATE agents SET deleted_at = CURRENT_TIMESTAMP WHERE agent_id = 'p2'`)
	tick(t, db)
	wantServed(t, db, "p1", true)

	// The node that joined is covered from now on: its next version needs an approval.
	seedConfig(t, db, "own", "own-v2")
	if _, err := BumpConfigRevision(db); err != nil {
		t.Fatal(err)
	}
	tick(t, db)
	wantServed(t, db, "p3", false)
	wantServed(t, db, "p1", false)
	if g, _ := GetGroupGate(db, 2); g.State != GateStateManualWait {
		t.Fatalf("state = %s, want manual_wait", g.State)
	}
}

// A node that joins together with a publication does not carry the approval over.
func TestApprovalEndsWithAPublicationDuringAJoin(t *testing.T) {
	db := approvedProd(t)
	publish(t, db, "v2")
	joinProd(t, db, "p3", "cfg")
	for _, id := range []string{"r1", "r2"} { // the upstream ring validates v2
		mustExecStore(t, db, `UPDATE agents SET state = 'Success', applied_config_checksum = (SELECT mof_sha256 FROM configuration_model WHERE name = 'cfg') WHERE agent_id = ?`, id)
	}
	tick(t, db)
	wantServed(t, db, "p1", false)
	wantServed(t, db, "p3", false)
}

// Only nodes that were never approved are left: nothing was approved for them.
func TestApprovalEndsWithItsLastNode(t *testing.T) {
	db := approvedProd(t)
	mustExecStore(t, db, `DELETE FROM agent_tags WHERE agent_id IN ('p1', 'p2')`)
	mustExecStore(t, db, `UPDATE agents SET deleted_at = CURRENT_TIMESTAMP WHERE agent_id IN ('p1', 'p2')`)
	seedConfig(t, db, "own", "own-v1")
	joinProd(t, db, "p3", "own")
	wantServed(t, db, "p3", false)
}

// An approval made before the nodes were recorded is completed by the next pass.
func TestApprovalWithoutRecordedNodes(t *testing.T) {
	db := approvedProd(t)
	mustExecStore(t, db, `UPDATE group_gate SET approved_members = NULL WHERE group_id = 2`)
	tick(t, db)
	joinProd(t, db, "p3", "cfg")
	wantServed(t, db, "p1", true)
}

// A node that joins neither restarts the observation window of an approved ring nor
// prevents the approval from being recalled.
func TestApprovalWithObservationWindow(t *testing.T) {
	db, _, _ := ringLab(t, "manual")
	mustExecStore(t, db, `UPDATE group_rollout_policy SET observation_minutes = 30 WHERE group_id = 2`)
	tick(t, db)
	mustExecStore(t, db, `UPDATE group_gate SET satisfied_since = '2020-01-01 00:00:00' WHERE group_id = 2`)
	if err := ApproveGroupGate(db, "sqlite", 2, "admin", "go"); err != nil {
		t.Fatal(err)
	}
	joinProd(t, db, "p3", "cfg")
	wantServed(t, db, "p1", true)
	if err := UndoApprovalGroupGate(db, "sqlite", 2, "admin", "wait"); err != nil {
		t.Fatalf("undo: %v", err)
	}
	wantServed(t, db, "p1", false)
}

func TestApproveRefusesAnEmptyRing(t *testing.T) {
	db, _, _ := ringLab(t, "manual")
	mustExecStore(t, db, `UPDATE agents SET deleted_at = CURRENT_TIMESTAMP WHERE agent_id IN ('p1', 'p2')`)
	tick(t, db)
	if g, _ := GetGroupGate(db, 2); g.State != GateStateManualWait {
		t.Fatalf("state = %s, want manual_wait", g.State)
	}
	if err := ApproveGroupGate(db, "sqlite", 2, "admin", "go"); !errors.Is(err, ErrGateEmptyRing) {
		t.Fatalf("err = %v, want ErrGateEmptyRing", err)
	}
	if g, _ := GetGroupGate(db, 2); g.ApprovedVersion != "" {
		t.Fatal("an approval was recorded for an empty ring")
	}
}
