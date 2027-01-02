package store

// MSSQL integration test for item 6 (manual promotion approval). It drives the
// approve / undo store paths against a REAL SQL Server (only runs when
// MSSQL_TEST_PASSWORD is set, like the other mssql_test tests) to prove the
// MERGE upserts, the approved_* columns and served_at all persist on a real
// engine — the only thing a unit test of the statement strings cannot do.
//
// It intentionally mirrors TestApproveGroupGate_* / TestUndoApprovalGroupGate_*
// (the SQLite unit tests) but uses CreateGroup (IDENTITY id, read back) and the
// mssql driver for every store call.

import (
	"errors"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
)

func TestMSSQL_ManualApproval(t *testing.T) {
	host, port, user, pass := mssqlTestConfig(t)
	db := mssqlFreshTestDB(t, user, pass, host, port)

	// Force config.Current to the mssql driver so the store helpers that read it
	// (e.g. currentDriver in NowValue / newestDriverAsString) behave like the
	// production app, and the output/identity inserts use the MSSQL path.
	prev := config.Current
	config.Current = &config.AppConfig{Database: config.DBConfig{Driver: "mssql"}}
	t.Cleanup(func() { config.Current = prev })

	const actor = "admin@example.test"

	// Create the ring (IDENTITY id read back by name) and seed a config + member.
	gid, err := CreateGroup(db, "manual-ring", "manual promotion ring", 1)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	if gid <= 0 {
		t.Fatalf("CreateGroup returned id %d, want positive", gid)
	}
	ck := seedConfig(t, db, "cfg", "mof-content")
	rolloutSeedAgent(t, db, "a1", "NODE-A1", "cfg", "OLD", "Success")
	assignAgent(t, db, "a1", gid)

	setRolloutMaster(t, db, true)
	if err := SaveRolloutPolicy(db, "mssql", RolloutPolicy{GroupID: gid, GateEnabled: true, PromotionMode: "manual", PromotionPercent: 100, FailureTolerancePct: 10}); err != nil {
		t.Fatalf("SaveRolloutPolicy: %v", err)
	}

	// The fresh evaluation must be manual_wait (a precondition for approval).
	dec, err := evaluateGroupGate(db, gid, "manual-ring")
	if err != nil {
		t.Fatalf("evaluateGroupGate: %v", err)
	}
	if dec.State != GateStateManualWait || !dec.Blocked {
		t.Fatalf("expected manual_wait before approval, got state=%s blocked=%v", dec.State, dec.Blocked)
	}

	// Approve -> open, approved_* persisted, manual_open event recorded.
	if err := ApproveGroupGate(db, "mssql", gid, actor, "go rc3"); err != nil {
		t.Fatalf("ApproveGroupGate: %v", err)
	}
	gate, err := GetGroupGate(db, gid)
	if err != nil {
		t.Fatalf("GetGroupGate (approved): %v", err)
	}
	if gate.State != GateStateOpen {
		t.Fatalf("gate state after approval = %q, want %q", gate.State, GateStateOpen)
	}
	if gate.ApprovedVersion == "" || gate.ApprovedBy != actor || gate.ApprovedAt == "" {
		t.Fatalf("approval not persisted: %+v", gate)
	}
	if gate.ForcedBy != "" {
		t.Fatalf("approval must not touch the forced_* columns, got forced_by=%q", gate.ForcedBy)
	}
	events, err := ListGroupGateEvents(db, gid, 10)
	if err != nil {
		t.Fatalf("ListGroupGateEvents: %v", err)
	}
	if len(events) == 0 || events[0].Action != GateEventManualOpen {
		t.Fatalf("expected a manual_open event, got %+v", events)
	}

	// A node that joins keeps the approval, which then covers it.
	rolloutSeedAgent(t, db, "a2", "NODE-A2", "cfg", "", "pending_apply")
	assignAgent(t, db, "a2", gid)
	if _, err := ensureGroupGateRefreshed(db, "mssql", gid, "manual-ring", currentGroupVersion(db, gid), currentConfigRevision(db)); err != nil {
		t.Fatalf("refresh after a join: %v", err)
	}
	joined, err := GetGroupGate(db, gid)
	if err != nil {
		t.Fatalf("GetGroupGate (joined): %v", err)
	}
	if joined.State != GateStateOpen || joined.ApprovedVersion == gate.ApprovedVersion || joined.ApprovedBy != actor {
		t.Fatalf("approval after a join: %+v", joined)
	}

	// Undo before any node is served -> success, ring back to manual_wait, the
	// approved_* columns cleared and an approval_revoked event recorded.
	if err := UndoApprovalGroupGate(db, "mssql", gid, actor, "undo"); err != nil {
		t.Fatalf("UndoApprovalGroupGate before serve: %v", err)
	}
	gate, err = GetGroupGate(db, gid)
	if err != nil {
		t.Fatalf("GetGroupGate (undone): %v", err)
	}
	if gate.State != GateStateManualWait {
		t.Fatalf("gate state after undo = %q, want manual_wait", gate.State)
	}
	if gate.ApprovedVersion != "" || gate.ApprovedBy != "" || gate.ApprovedAt != "" {
		t.Fatalf("approval was not cleared: %+v", gate)
	}
	events, err = ListGroupGateEvents(db, gid, 10)
	if err != nil {
		t.Fatalf("ListGroupGateEvents (undo): %v", err)
	}
	if len(events) == 0 || events[0].Action != GateEventApprovalRevoked {
		t.Fatalf("expected an approval_revoked event, got %+v", events)
	}

	// Approve again, then serve a node AFTER the approval -> undo is refused with
	// a count (the version is no longer recallable).
	if err := ApproveGroupGate(db, "mssql", gid, actor, "go again"); err != nil {
		t.Fatalf("ApproveGroupGate (2nd): %v", err)
	}
	gate, err = GetGroupGate(db, gid)
	if err != nil {
		t.Fatalf("GetGroupGate (re-approved): %v", err)
	}
	// served_at is DATETIME2 on SQL Server; bind a time clearly after the approval
	// so the undo precondition sees the node as served since approval.
	if _, err := db.Exec(`UPDATE agents SET served_config_name = 'cfg', served_config_checksum = ?, served_at = ? WHERE agent_id = 'a1'`,
		ck, time.Now().UTC().Add(time.Minute)); err != nil {
		t.Fatalf("mark a1 served: %v", err)
	}
	err = UndoApprovalGroupGate(db, "mssql", gid, actor, "undo")
	var servedErr *ApprovalServedError
	if !errors.As(err, &servedErr) || servedErr.Count < 1 {
		t.Fatalf("expected *ApprovalServedError with count>=1 after a node was served, got %v", err)
	}
}
