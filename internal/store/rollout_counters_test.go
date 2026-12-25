package store

import (
	"fmt"
	"testing"
)

// ---------------------------------------------------------------------------
// Item 4 — ring detail counters. The materialized group_gate row must carry the
// same applied / validated / total counts that the ring list computes live, so a
// ring detail page (which reads the gate row) never shows 0/0/0 while the list
// shows e.g. 3/6. ensureGroupGateRefreshed is the only persisting writer.
// ---------------------------------------------------------------------------

// TestEnsureGroupGateRefreshed_PersistsCounters verifies that after a monitor
// refresh the group_gate row holds the live member counters.
func TestEnsureGroupGateRefreshed_PersistsCounters(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	ck := seedConfig(t, database, "cfg", "mof-content")

	// 6 enrolled members: 3 validated, 1 applied-but-Failure, 2 not applied.
	for i := 0; i < 3; i++ {
		id := fmt.Sprintf("a%d", i)
		rolloutSeedAgent(t, database, id, "NODE-"+id, "cfg", ck, "Success")
		assignAgent(t, database, id, 1)
	}
	rolloutSeedAgent(t, database, "a3", "NODE-A3", "cfg", ck, "Failure")
	assignAgent(t, database, "a3", 1)
	rolloutSeedAgent(t, database, "a4", "NODE-A4", "cfg", "", "")
	assignAgent(t, database, "a4", 1)
	rolloutSeedAgent(t, database, "a5", "NODE-A5", "cfg", "", "")
	assignAgent(t, database, "a5", 1)

	if err := SaveRolloutPolicy(database, "sqlite", RolloutPolicy{GroupID: 1, GateEnabled: true, PromotionMode: "automatic", PromotionPercent: 100, FailureTolerancePct: 10}); err != nil {
		t.Fatalf("policy: %v", err)
	}

	// Live progress (what the ring list shows).
	prog, err := ComputeGroupProgress(database, 1)
	if err != nil {
		t.Fatalf("ComputeGroupProgress: %v", err)
	}
	if prog.Total != 6 || prog.Applied != 4 || prog.Validated != 3 {
		t.Fatalf("unexpected live progress: %+v (want total=6 applied=4 validated=3)", prog)
	}

	// Refresh the gate (as the monitor does) and read the materialized row.
	v := currentGroupVersion(database, 1)
	rev := currentConfigRevision(database)
	if _, err := ensureGroupGateRefreshed(database, "sqlite", 1, "A", v, rev); err != nil {
		t.Fatalf("ensureGroupGateRefreshed: %v", err)
	}
	gate, err := GetGroupGate(database, 1)
	if err != nil {
		t.Fatalf("GetGroupGate: %v", err)
	}
	if gate.TotalMembers != prog.Total || gate.AppliedMembers != prog.Applied || gate.ValidatedMembers != prog.Validated {
		t.Fatalf("gate counters %d/%d/%d must match live progress %d/%d/%d",
			gate.AppliedMembers, gate.ValidatedMembers, gate.TotalMembers,
			prog.Applied, prog.Validated, prog.Total)
	}
	if gate.TotalMembers != 6 || gate.AppliedMembers != 4 || gate.ValidatedMembers != 3 {
		t.Fatalf("gate counters = %d/%d/%d, want applied=4 validated=3 total=6",
			gate.AppliedMembers, gate.ValidatedMembers, gate.TotalMembers)
	}
}
