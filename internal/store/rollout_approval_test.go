package store

import (
	"errors"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// Item 6 — manual promotion approval. ApproveGroupGate releases a manual-mode
// ring only when a fresh evaluation returns manual_wait; the approval is
// version-scoped and distinct from an emergency force. UndoApprovalGroupGate
// recalls it only while no node of the ring has been served the current version.
// ---------------------------------------------------------------------------

func TestApproveGroupGate_ManualWaitOpens(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	ck := seedConfig(t, database, "cfg", "mof-content")
	// One applied+Success member keeps the ring from being empty (and avoids an
	// auto-freeze), so a fresh evaluation returns manual_wait.
	rolloutSeedAgent(t, database, "a1", "NODE-A1", "cfg", ck, "Success")
	assignAgent(t, database, "a1", 1)
	if err := SaveRolloutPolicy(database, "sqlite", RolloutPolicy{GroupID: 1, GateEnabled: true, PromotionMode: "manual", PromotionPercent: 100, FailureTolerancePct: 10}); err != nil {
		t.Fatalf("policy: %v", err)
	}

	dec, err := evaluateGroupGate(database, 1, "A")
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if dec.State != GateStateManualWait || !dec.Blocked {
		t.Fatalf("expected manual_wait before approval, got state=%s blocked=%v", dec.State, dec.Blocked)
	}

	if err := ApproveGroupGate(database, "sqlite", 1, "admin@example.com", "go rc3"); err != nil {
		t.Fatalf("ApproveGroupGate: %v", err)
	}
	gate, err := GetGroupGate(database, 1)
	if err != nil {
		t.Fatalf("GetGroupGate: %v", err)
	}
	if gate.State != GateStateOpen {
		t.Fatalf("gate state after approval = %q, want %q", gate.State, GateStateOpen)
	}
	if gate.ApprovedVersion == "" || gate.ApprovedBy != "admin@example.com" || gate.ApprovedAt == "" {
		t.Fatalf("approval not recorded: %+v", gate)
	}
	if gate.ForcedBy != "" {
		t.Fatalf("approval must not touch the forced_* columns (approval is distinct from force), got forced_by=%q", gate.ForcedBy)
	}
	// A fresh evaluation now sees the approval and opens the ring.
	dec2, _ := evaluateGroupGate(database, 1, "A")
	if dec2.State != GateStateOpen || dec2.Blocked {
		t.Fatalf("evaluation after approval = state=%s blocked=%v, want open", dec2.State, dec2.Blocked)
	}
	// The gate history records a manual_open event (distinct from force_open).
	events, err := ListGroupGateEvents(database, 1, 10)
	if err != nil {
		t.Fatalf("events: %v", err)
	}
	if len(events) == 0 || events[0].Action != GateEventManualOpen {
		t.Fatalf("expected a manual_open event, got %+v", events)
	}
}

func TestApproveGroupGate_AutomaticModeRejected(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	seedConfig(t, database, "cfg", "mof-content")
	// automatic mode (default gate_enabled) evaluates to open, not manual_wait.
	if err := SaveRolloutPolicy(database, "sqlite", RolloutPolicy{GroupID: 1, GateEnabled: true, PromotionMode: "automatic", PromotionPercent: 100, FailureTolerancePct: 10}); err != nil {
		t.Fatalf("policy: %v", err)
	}
	err := ApproveGroupGate(database, "sqlite", 1, "admin@example.com", "go")
	if !errors.Is(err, ErrGateNotManualWait) {
		t.Fatalf("expected ErrGateNotManualWait for automatic mode, got %v", err)
	}
}

func TestApproveGroupGate_DependencyUnmetRejected(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	seedGroup(t, database, 2, "B")
	ck := seedConfig(t, database, "cfg", "mof-content")
	rolloutSeedAgent(t, database, "a1", "NODE-A1", "cfg", ck, "Success")
	assignAgent(t, database, "a1", 1)
	// Ring 1 depends on ring 2, which has no validated member -> gate closed.
	if err := AddGroupDependency(database, 1, 2); err != nil {
		t.Fatalf("dep: %v", err)
	}
	if err := SaveRolloutPolicy(database, "sqlite", RolloutPolicy{GroupID: 1, GateEnabled: true, PromotionMode: "manual", PromotionPercent: 100, FailureTolerancePct: 10}); err != nil {
		t.Fatalf("policy: %v", err)
	}
	err := ApproveGroupGate(database, "sqlite", 1, "admin@example.com", "go")
	if !errors.Is(err, ErrGateNotManualWait) {
		t.Fatalf("expected ErrGateNotManualWait when a dependency is unmet, got %v", err)
	}
}

func TestApproveGroupGate_NewVersionResets(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	ck := seedConfig(t, database, "cfg", "mof-content")
	rolloutSeedAgent(t, database, "a1", "NODE-A1", "cfg", ck, "Success")
	assignAgent(t, database, "a1", 1)
	if err := SaveRolloutPolicy(database, "sqlite", RolloutPolicy{GroupID: 1, GateEnabled: true, PromotionMode: "manual", PromotionPercent: 100, FailureTolerancePct: 10}); err != nil {
		t.Fatalf("policy: %v", err)
	}
	if err := ApproveGroupGate(database, "sqlite", 1, "admin@example.com", "go"); err != nil {
		t.Fatalf("ApproveGroupGate: %v", err)
	}
	// Publish a NEW config checksum for the ring (the member's config content
	// changes), so the ring's current version changes.
	seedConfig(t, database, "cfg", "mof-content-2")
	// The stored approval now refers to the OLD version; a fresh evaluation must
	// hold the ring at manual_wait again.
	dec, err := evaluateGroupGate(database, 1, "A")
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if dec.State != GateStateManualWait || !dec.Blocked {
		t.Fatalf("expected manual_wait after the version changed, got state=%s blocked=%v", dec.State, dec.Blocked)
	}
	// Undo is no longer possible (the approval is not for the current version).
	if err := UndoApprovalGroupGate(database, "sqlite", 1, "admin@example.com", "undo"); !errors.Is(err, ErrGateNoActiveApproval) {
		t.Fatalf("expected ErrGateNoActiveApproval after version change, got %v", err)
	}
}

func TestUndoApprovalGroupGate_NoActiveApproval(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	ck := seedConfig(t, database, "cfg", "mof-content")
	rolloutSeedAgent(t, database, "a1", "NODE-A1", "cfg", ck, "Success")
	assignAgent(t, database, "a1", 1)
	if err := SaveRolloutPolicy(database, "sqlite", RolloutPolicy{GroupID: 1, GateEnabled: true, PromotionMode: "manual", PromotionPercent: 100, FailureTolerancePct: 10}); err != nil {
		t.Fatalf("policy: %v", err)
	}
	if err := UndoApprovalGroupGate(database, "sqlite", 1, "admin@example.com", "undo"); !errors.Is(err, ErrGateNoActiveApproval) {
		t.Fatalf("expected ErrGateNoActiveApproval with no approval, got %v", err)
	}
}

func TestUndoApprovalGroupGate_BeforeServeSucceeds(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	ck := seedConfig(t, database, "cfg", "mof-content")
	rolloutSeedAgent(t, database, "a1", "NODE-A1", "cfg", ck, "Success")
	assignAgent(t, database, "a1", 1)
	if err := SaveRolloutPolicy(database, "sqlite", RolloutPolicy{GroupID: 1, GateEnabled: true, PromotionMode: "manual", PromotionPercent: 100, FailureTolerancePct: 10}); err != nil {
		t.Fatalf("policy: %v", err)
	}
	if err := ApproveGroupGate(database, "sqlite", 1, "admin@example.com", "go"); err != nil {
		t.Fatalf("ApproveGroupGate: %v", err)
	}
	if err := UndoApprovalGroupGate(database, "sqlite", 1, "admin@example.com", "undo"); err != nil {
		t.Fatalf("UndoApprovalGroupGate before any node served: %v", err)
	}
	gate, err := GetGroupGate(database, 1)
	if err != nil {
		t.Fatalf("GetGroupGate: %v", err)
	}
	if gate.State != GateStateManualWait {
		t.Fatalf("gate state after undo = %q, want manual_wait", gate.State)
	}
	if gate.ApprovedVersion != "" || gate.ApprovedBy != "" || gate.ApprovedAt != "" {
		t.Fatalf("approval was not cleared: %+v", gate)
	}
	// A fresh evaluation holds the ring at manual_wait (the pull path refuses).
	dec, _ := evaluateGroupGate(database, 1, "A")
	if dec.State != GateStateManualWait || !dec.Blocked {
		t.Fatalf("evaluation after undo = state=%s blocked=%v, want manual_wait", dec.State, dec.Blocked)
	}
	events, err := ListGroupGateEvents(database, 1, 10)
	if err != nil {
		t.Fatalf("events: %v", err)
	}
	if len(events) == 0 || events[0].Action != GateEventApprovalRevoked {
		t.Fatalf("expected an approval_revoked event, got %+v", events)
	}
}

func TestUndoApprovalGroupGate_AfterServeRejected(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	ck := seedConfig(t, database, "cfg", "mof-content")
	rolloutSeedAgent(t, database, "a1", "NODE-A1", "cfg", ck, "Success")
	assignAgent(t, database, "a1", 1)
	rolloutSeedAgent(t, database, "a2", "NODE-A2", "cfg", "", "")
	assignAgent(t, database, "a2", 1)
	if err := SaveRolloutPolicy(database, "sqlite", RolloutPolicy{GroupID: 1, GateEnabled: true, PromotionMode: "manual", PromotionPercent: 100, FailureTolerancePct: 10}); err != nil {
		t.Fatalf("policy: %v", err)
	}
	if err := ApproveGroupGate(database, "sqlite", 1, "admin@example.com", "go"); err != nil {
		t.Fatalf("ApproveGroupGate: %v", err)
	}
	gate, _ := GetGroupGate(database, 1)
	approvedAt := gate.ApprovedAt
	// One node has been served the current version since the approval.
	if _, err := database.Exec(`UPDATE agents SET served_config_name = 'cfg', served_config_checksum = ?, served_at = ? WHERE agent_id = 'a2'`, ck, approvedAt); err != nil {
		t.Fatalf("mark a2 served: %v", err)
	}
	err := UndoApprovalGroupGate(database, "sqlite", 1, "admin@example.com", "undo")
	var servedErr *ApprovalServedError
	if !errors.As(err, &servedErr) || servedErr.Count != 1 {
		t.Fatalf("expected *ApprovalServedError with count 1, got %v", err)
	}
}

func TestApprove_ForceDifferentEvents(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	ck := seedConfig(t, database, "cfg", "mof-content")
	rolloutSeedAgent(t, database, "a1", "NODE-A1", "cfg", ck, "Success")
	assignAgent(t, database, "a1", 1)
	if err := SaveRolloutPolicy(database, "sqlite", RolloutPolicy{GroupID: 1, GateEnabled: true, PromotionMode: "manual", PromotionPercent: 100, FailureTolerancePct: 10}); err != nil {
		t.Fatalf("policy: %v", err)
	}
	if err := ApproveGroupGate(database, "sqlite", 1, "admin@example.com", "approve"); err != nil {
		t.Fatalf("ApproveGroupGate: %v", err)
	}
	// Force on the same ring produces a force_open event (distinct from manual_open).
	if err := ForceGroupGateOpen(database, "sqlite", 1, "admin@example.com", "emergency"); err != nil {
		t.Fatalf("ForceGroupGateOpen: %v", err)
	}
	events, err := ListGroupGateEvents(database, 1, 20)
	if err != nil {
		t.Fatalf("events: %v", err)
	}
	// Newest first; the two newest events must be force_open then manual_open.
	if len(events) < 2 {
		t.Fatalf("expected at least 2 events, got %d", len(events))
	}
	if events[0].Action != GateEventForceOpen {
		t.Fatalf("newest event = %q, want force_open (approval and force must differ)", events[0].Action)
	}
	if events[1].Action != GateEventManualOpen {
		t.Fatalf("second event = %q, want manual_open", events[1].Action)
	}
}

func TestApproveGroupGate_FrozenRejected(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	ck := seedConfig(t, database, "cfg", "mof-content")
	rolloutSeedAgent(t, database, "a1", "NODE-A1", "cfg", ck, "Success")
	assignAgent(t, database, "a1", 1)
	if err := SaveRolloutPolicy(database, "sqlite", RolloutPolicy{GroupID: 1, GateEnabled: true, PromotionMode: "manual", PromotionPercent: 100, FailureTolerancePct: 10}); err != nil {
		t.Fatalf("policy: %v", err)
	}
	if err := FreezeGroupGate(database, "sqlite", 1, "admin@example.com", "rollback"); err != nil {
		t.Fatalf("FreezeGroupGate: %v", err)
	}
	// A frozen ring evaluates to frozen, so it is not approvable.
	if err := ApproveGroupGate(database, "sqlite", 1, "admin@example.com", "go"); !errors.Is(err, ErrGateNotManualWait) {
		t.Fatalf("expected ErrGateNotManualWait on a frozen ring, got %v", err)
	}
}

func TestUndoApprovalGroupGate_FrozenStaysClosed(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	ck := seedConfig(t, database, "cfg", "mof-content")
	rolloutSeedAgent(t, database, "a1", "NODE-A1", "cfg", ck, "Success")
	assignAgent(t, database, "a1", 1)
	if err := SaveRolloutPolicy(database, "sqlite", RolloutPolicy{GroupID: 1, GateEnabled: true, PromotionMode: "manual", PromotionPercent: 100, FailureTolerancePct: 10}); err != nil {
		t.Fatalf("policy: %v", err)
	}
	if err := ApproveGroupGate(database, "sqlite", 1, "admin@example.com", "go"); err != nil {
		t.Fatalf("ApproveGroupGate: %v", err)
	}
	// Freeze after approval: the manual freeze wins (the evaluation order checks
	// frozen_manually before the manual branch).
	if err := FreezeGroupGate(database, "sqlite", 1, "admin@example.com", "stop"); err != nil {
		t.Fatalf("FreezeGroupGate: %v", err)
	}
	dec, _ := evaluateGroupGate(database, 1, "A")
	if dec.State != GateStateFrozen || !dec.Blocked {
		t.Fatalf("expected frozen to win over an approval, got state=%s blocked=%v", dec.State, dec.Blocked)
	}
}

// guard that a manual ring with the stated members really does reach manual_wait
// (catches a regression where the approval path no longer sees manual_wait).
func TestApproveGroupGate_PreconditionIsManualWait(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	ck := seedConfig(t, database, "cfg", "mof-content")
	rolloutSeedAgent(t, database, "a1", "NODE-A1", "cfg", ck, "Success")
	assignAgent(t, database, "a1", 1)
	if err := SaveRolloutPolicy(database, "sqlite", RolloutPolicy{GroupID: 1, GateEnabled: true, PromotionMode: "manual", PromotionPercent: 100, FailureTolerancePct: 10}); err != nil {
		t.Fatalf("policy: %v", err)
	}
	dec, err := evaluateGroupGate(database, 1, "A")
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if dec.State != GateStateManualWait || !strings.Contains(dec.Reason, "requires manual promotion approval") {
		t.Fatalf("expected the manual_wait precondition, got state=%s reason=%q", dec.State, dec.Reason)
	}
}
