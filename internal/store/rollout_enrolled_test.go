package store

import (
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// Item 5 — non-enrolled (pre-enrolled) nodes must not block a ring's
// progression. The single "enrolled" predicate is agentEnrolled (Go) and
// enrolledStateSQL (SQL); every progression path (computeGroupProgressAggregated,
// activeGroupMembers, the deployment-window pinning) uses it.
// ---------------------------------------------------------------------------

// TestAgentEnrolled verifies the Go predicate is the single source of truth: a
// pre-enrolled state (waiting_for_registration, legacy pending_enroll) is NOT
// enrolled; everything else (including a node awaiting re-registration) IS.
func TestAgentEnrolled(t *testing.T) {
	cases := []struct {
		state string
		want  bool
	}{
		{"", true},
		{"Success", true},
		{"failure", true},
		{"pending_apply", true},
		{"pending_reregistration", true}, // was enrolled before, still counts (safe side)
		{"ok", true},
		{"waiting_for_registration", false},
		{"pending_enroll", false}, // legacy pre-enrolment
		{" WAITING_FOR_REGISTRATION ", false},
		{"PENDING_ENROLL", false},
	}
	for _, c := range cases {
		if got := agentEnrolled(c.state); got != c.want {
			t.Errorf("agentEnrolled(%q) = %v, want %v", c.state, got, c.want)
		}
	}
}

// TestComputeGroupProgress_ExcludesPreEnrolled: a ring with 3 enrolled validated
// + 2 pre-enrolled nodes reports 3/3 (validated, total) with the pre-enrolled
// counted separately (2) and absent from Missing.
func TestComputeGroupProgress_ExcludesPreEnrolled(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	ck := seedConfig(t, database, "cfg", "mof-content")

	for _, id := range []string{"a1", "a2", "a3"} {
		rolloutSeedAgent(t, database, id, "NODE-"+id, "cfg", ck, "Success")
		assignAgent(t, database, id, 1)
	}
	for _, id := range []string{"p1", "p2"} {
		rolloutSeedAgent(t, database, id, "PEN-"+id, "cfg", "", "waiting_for_registration")
		assignAgent(t, database, id, 1)
	}

	p, err := ComputeGroupProgress(database, 1)
	if err != nil {
		t.Fatalf("ComputeGroupProgress: %v", err)
	}
	if p.Total != 3 || p.Applied != 3 || p.Validated != 3 {
		t.Fatalf("expected total=3 applied=3 validated=3, got %+v", p)
	}
	if p.NotEnrolled != 2 {
		t.Fatalf("expected NotEnrolled=2, got %d", p.NotEnrolled)
	}
	if len(p.Missing) != 0 {
		t.Fatalf("pre-enrolled nodes must not be in Missing, got %v", p.Missing)
	}
	// The pre-enrolled names are collected separately.
	if len(p.NotEnrolledNames) != 2 {
		t.Fatalf("expected 2 pre-enrolled names, got %v", p.NotEnrolledNames)
	}
}

// TestComputeGroupProgress_PreEnrolledNeverInMissing: a pre-enrolled node mixed
// with an enrolled-but-not-applied node must not appear in Missing (only the
// enrolled one), and must not lower the ratio.
func TestComputeGroupProgress_PreEnrolledNeverInMissing(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	seedConfig(t, database, "cfg", "mof-content")

	// enrolled, not applied -> Missing
	rolloutSeedAgent(t, database, "a1", "NODE-A1", "cfg", "", "")
	assignAgent(t, database, "a1", 1)
	// pre-enrolled -> excluded entirely
	rolloutSeedAgent(t, database, "p1", "PEN-P1", "cfg", "", "waiting_for_registration")
	assignAgent(t, database, "p1", 1)

	p, err := ComputeGroupProgress(database, 1)
	if err != nil {
		t.Fatalf("ComputeGroupProgress: %v", err)
	}
	if p.Total != 1 || p.NotEnrolled != 1 {
		t.Fatalf("expected total=1 notEnrolled=1, got %+v", p)
	}
	if len(p.Missing) != 1 || p.Missing[0] != "NODE-A1" {
		t.Fatalf("expected only the enrolled node in Missing, got %v", p.Missing)
	}
	for _, m := range p.Missing {
		if strings.HasPrefix(m, "PEN-") {
			t.Fatalf("pre-enrolled node %q leaked into Missing", m)
		}
	}
}

// TestComputeGroupProgress_AllPreEnrolled_Empty: a ring holding only pre-enrolled
// nodes becomes Total == 0 (the empty-ring semantics of item 3) with the
// pre-enrolled count surfaced, so the blocking reason distinguishes it from a
// rule typo.
func TestComputeGroupProgress_AllPreEnrolled_Empty(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	seedConfig(t, database, "cfg", "mof-content")

	for _, id := range []string{"p1", "p2", "p3"} {
		rolloutSeedAgent(t, database, id, "PEN-"+id, "cfg", "", "waiting_for_registration")
		assignAgent(t, database, id, 1)
	}

	p, err := ComputeGroupProgress(database, 1)
	if err != nil {
		t.Fatalf("ComputeGroupProgress: %v", err)
	}
	if p.Total != 0 || p.Validated != 0 {
		t.Fatalf("expected empty ring (total=0 validated=0), got %+v", p)
	}
	if p.NotEnrolled != 3 {
		t.Fatalf("expected NotEnrolled=3, got %d", p.NotEnrolled)
	}
	if len(p.Missing) != 0 {
		t.Fatalf("expected no Missing, got %v", p.Missing)
	}
}

// TestEvaluateGate_DownstreamOpensWithPreEnrolledUpstream: an upstream ring whose
// 3 enrolled members are all validated (plus 2 pre-enrolled) satisfies a 100 %
// threshold; the dependent ring opens.
func TestEvaluateGate_DownstreamOpensWithPreEnrolledUpstream(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	seedGroup(t, database, 2, "B")
	ck := seedConfig(t, database, "cfg", "mof-content")

	for _, id := range []string{"a1", "a2", "a3"} {
		rolloutSeedAgent(t, database, id, "NODE-"+id, "cfg", ck, "Success")
		assignAgent(t, database, id, 1)
	}
	// Two pre-enrolled nodes that would previously have kept A below 100%.
	rolloutSeedAgent(t, database, "p1", "PEN-P1", "cfg", "", "waiting_for_registration")
	assignAgent(t, database, "p1", 1)
	rolloutSeedAgent(t, database, "p2", "PEN-P2", "cfg", "", "waiting_for_registration")
	assignAgent(t, database, "p2", 1)

	rolloutSeedAgent(t, database, "b1", "NODE-B", "cfg", "", "")
	assignAgent(t, database, "b1", 2)
	if err := AddGroupDependency(database, 2, 1); err != nil {
		t.Fatalf("dep: %v", err)
	}
	if err := SaveRolloutPolicy(database, "sqlite", RolloutPolicy{GroupID: 2, GateEnabled: true, PromotionMode: "automatic", PromotionPercent: 100, FailureTolerancePct: 10}); err != nil {
		t.Fatalf("policy: %v", err)
	}

	dec, err := EvaluateGate(database, "b1")
	if err != nil {
		t.Fatalf("EvaluateGate: %v", err)
	}
	if dec.Blocked {
		t.Fatalf("expected downstream gate open (3/3 enrolled validated), got blocked: %s", dec.Reason)
	}
}

// TestEvaluateGate_AllPreEnrolledUpstream_EmptyDependency: an upstream ring that
// holds only pre-enrolled nodes reads as empty (Total == 0). With the default
// empty_dependency=block the dependent ring closes with a reason that names the
// pre-enrolled count (so it is not mistaken for a rule typo); with empty_dependency
// =open it opens.
func TestEvaluateGate_AllPreEnrolledUpstream_EmptyDependency(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	seedGroup(t, database, 2, "B")
	seedConfig(t, database, "cfg", "mof-content")

	// A holds only pre-enrolled nodes.
	rolloutSeedAgent(t, database, "p1", "PEN-P1", "cfg", "", "waiting_for_registration")
	assignAgent(t, database, "p1", 1)
	rolloutSeedAgent(t, database, "p2", "PEN-P2", "cfg", "", "waiting_for_registration")
	assignAgent(t, database, "p2", 1)

	rolloutSeedAgent(t, database, "b1", "NODE-B", "cfg", "", "")
	assignAgent(t, database, "b1", 2)
	if err := AddGroupDependency(database, 2, 1); err != nil {
		t.Fatalf("dep: %v", err)
	}

	// Default (block): the dependent ring closes; reason names the pre-enrolled count.
	if err := SaveRolloutPolicy(database, "sqlite", RolloutPolicy{GroupID: 2, GateEnabled: true, PromotionMode: "automatic", PromotionPercent: 100, FailureTolerancePct: 10}); err != nil {
		t.Fatalf("policy: %v", err)
	}
	dec, err := EvaluateGate(database, "b1")
	if err != nil {
		t.Fatalf("EvaluateGate: %v", err)
	}
	if !dec.Blocked {
		t.Fatalf("expected downstream gate blocked by empty (all pre-enrolled) upstream")
	}
	if !strings.Contains(dec.Reason, "no enrolled node (2 pre-enrolled)") {
		t.Fatalf("expected reason to name the pre-enrolled count, got %q", dec.Reason)
	}

	// empty_dependency=open: the empty (all pre-enrolled) ring counts as satisfied.
	if err := SaveRolloutPolicy(database, "sqlite", RolloutPolicy{GroupID: 2, GateEnabled: true, PromotionMode: "automatic", PromotionPercent: 100, FailureTolerancePct: 10, EmptyDependency: EmptyDependencyOpen}); err != nil {
		t.Fatalf("policy: %v", err)
	}
	dec, err = EvaluateGate(database, "b1")
	if err != nil {
		t.Fatalf("EvaluateGate: %v", err)
	}
	if dec.Blocked {
		t.Fatalf("expected downstream gate open with empty_dependency=open, got blocked: %s", dec.Reason)
	}
}

// TestWindowMemberIDs_ExcludesPreEnrolled verifies the deployment-window pinning
// never pins a pre-enrolled node: it is not counted for the current version and
// therefore joins the NEXT version (spec, item 5).
func TestWindowMemberIDs_ExcludesPreEnrolled(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	rolloutSeedAgent(t, database, "a1", "ENR-01", "", "", "Success")
	assignAgent(t, database, "a1", 1)
	rolloutSeedAgent(t, database, "p1", "PEN-01", "", "", "waiting_for_registration")
	assignAgent(t, database, "p1", 1)

	ids, err := windowMemberIDs(database, 1)
	if err != nil {
		t.Fatalf("windowMemberIDs: %v", err)
	}
	if len(ids) != 1 || ids[0] != "a1" {
		t.Fatalf("windowMemberIDs must exclude pre-enrolled, got %v", ids)
	}

	// A pre-enrolled node that enrols mid-window is not pinned: a fresh window
	// snapshot for a NEW version picks it up (it joins the next version).
	if _, err := database.Exec(`UPDATE agents SET state = 'pending_apply' WHERE agent_id = 'p1'`); err != nil {
		t.Fatalf("enrol p1: %v", err)
	}
	// It is now enrolled, so a new window snapshot includes it.
	ids2, err := windowMemberIDs(database, 1)
	if err != nil {
		t.Fatalf("windowMemberIDs (after enrol): %v", err)
	}
	if len(ids2) != 2 {
		t.Fatalf("expected windowMemberIDs to include the newly-enrolled node for the next version, got %v", ids2)
	}
}

// TestComputeGroupProgress_PinnedWindowExcludesPreEnrolled verifies that when a
// version-scoped window is open its pinned denominator is closed at pinning time
// and a pre-enrolled node (enrolled later) is still not part of the CURRENT
// version's denominator.
func TestComputeGroupProgress_PinnedWindowExcludesPreEnrolled(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	ck := seedConfig(t, database, "cfg", "mof-content")
	rolloutSeedAgent(t, database, "a1", "ENR-01", "cfg", ck, "Success")
	assignAgent(t, database, "a1", 1)
	rolloutSeedAgent(t, database, "p1", "PEN-01", "cfg", "", "waiting_for_registration")
	assignAgent(t, database, "p1", 1)

	_ = setGroupGateState(database, "sqlite", GroupGate{GroupID: 1, State: GateStateClosed, Percent: 0})
	v := currentGroupVersion(database, 1)
	if v == "" {
		t.Fatalf("empty current version")
	}
	prev, _ := GetGroupGate(database, 1)
	if err := reconcileDeploymentWindow(database, "sqlite", 1, v, prev); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	// The pinned set holds only the enrolled member.
	var n int
	if err := database.QueryRow(`SELECT COUNT(*) FROM ring_deployment_members WHERE group_id = 1 AND version = ?`, v).Scan(&n); err != nil {
		t.Fatalf("count pinned: %v", err)
	}
	if n != 1 {
		t.Fatalf("expected 1 pinned member (pre-enrolled not pinned), got %d", n)
	}
	// Enrol the pre-enrolled node: the CURRENT version's pinned denominator
	// stays 1 (it joins the NEXT version).
	if _, err := database.Exec(`UPDATE agents SET state = 'pending_apply' WHERE agent_id = 'p1'`); err != nil {
		t.Fatalf("enrol p1: %v", err)
	}
	p, err := computeGroupProgressAggregated(database, 1)
	if err != nil {
		t.Fatalf("progress: %v", err)
	}
	if p.Total != 1 {
		t.Fatalf("pinned denominator must stay 1 for the current version, got %d", p.Total)
	}
}

// TestEvaluateOrphanGate_AllPreEnrolledRingSkipped verifies the orphan-ring path
// uses the same progress helper: a ring holding only pre-enrolled nodes reads as
// empty (Total 0) and is therefore not waited on by the orphan ring.
func TestEvaluateOrphanGate_AllPreEnrolledRingSkipped(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	seedConfig(t, database, "cfg", "mof-content")
	rolloutSeedAgent(t, database, "p1", "PEN-P1", "cfg", "", "waiting_for_registration")
	assignAgent(t, database, "p1", 1)

	dec, err := evaluateOrphanGate(database)
	if err != nil {
		t.Fatalf("evaluateOrphanGate: %v", err)
	}
	if dec.Blocked {
		t.Fatalf("orphan ring must not wait on an all-pre-enrolled gated ring, got blocked: %s", dec.Reason)
	}
}
