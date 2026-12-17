package db

import (
	"database/sql"
	"strings"
	"testing"
	"time"
)

// TestPullGateDecision_MasterOffOpen verifies that when the global "deploy by
// group" switch is off, the gate is always open (legacy behaviour), regardless of
// any persisted gate state.
func TestPullGateDecision_MasterOffOpen(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, false)
	seedConfig(t, database, "cfg", "mof")
	seedGroup(t, database, 1, "A")
	rolloutSeedAgent(t, database, "a1", "SRV-01", "cfg", "", "Success")
	assignAgent(t, database, "a1", 1)
	_ = setGroupGateState(database, "sqlite", GroupGate{GroupID: 1, State: GateStateClosed, Percent: 0})

	dec, err := PullGateDecision(database, "a1")
	if err != nil {
		t.Fatalf("PullGateDecision: %v", err)
	}
	if dec.Blocked || dec.State != GateStateOpen {
		t.Fatalf("expected open with master off, got blocked=%v state=%s", dec.Blocked, dec.State)
	}
}

// TestPullGateDecision_UsesPersistedClosed verifies the pull reads the persisted
// gate state (closed) instead of recomputing.
func TestPullGateDecision_UsesPersistedClosed(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedConfig(t, database, "cfg", "mof")
	seedGroup(t, database, 1, "A")
	rolloutSeedAgent(t, database, "a1", "SRV-01", "cfg", "", "Success")
	assignAgent(t, database, "a1", 1)
	_ = setGroupGateState(database, "sqlite", GroupGate{GroupID: 1, State: GateStateClosed, BlockingReason: "blocked by B", Percent: 40})

	dec, err := PullGateDecision(database, "a1")
	if err != nil {
		t.Fatalf("PullGateDecision: %v", err)
	}
	if !dec.Blocked || dec.State != GateStateClosed || dec.GroupName != "A" {
		t.Fatalf("expected closed/blocked for group A, got blocked=%v state=%s group=%s", dec.Blocked, dec.State, dec.GroupName)
	}
	if dec.Reason != "blocked by B" {
		t.Fatalf("expected blocking reason, got %q", dec.Reason)
	}
}

// TestPullGateDecision_MissingRow_FailsClosed verifies that a ring with no
// persisted gate decision is treated as blocked (fail-closed), never open.
func TestPullGateDecision_MissingRow_FailsClosed(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedConfig(t, database, "cfg", "mof")
	seedGroup(t, database, 1, "A")
	rolloutSeedAgent(t, database, "a1", "SRV-01", "cfg", "", "Success")
	assignAgent(t, database, "a1", 1)
	// No group_gate row persisted for group 1.

	dec, err := PullGateDecision(database, "a1")
	if err != nil {
		t.Fatalf("PullGateDecision: %v", err)
	}
	if !dec.Blocked || dec.State != GateStateError {
		t.Fatalf("expected fail-closed error on missing decision, got blocked=%v state=%s", dec.Blocked, dec.State)
	}
}

// TestPullGateDecision_DisabledGateOpen verifies that a ring whose gate is disabled
// runs open even if a stale persisted state is closed.
func TestPullGateDecision_DisabledGateOpen(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedConfig(t, database, "cfg", "mof")
	seedGroup(t, database, 1, "A")
	rolloutSeedAgent(t, database, "a1", "SRV-01", "cfg", "", "Success")
	assignAgent(t, database, "a1", 1)
	_ = setGroupGateState(database, "sqlite", GroupGate{GroupID: 1, State: GateStateClosed})
	_ = SaveRolloutPolicy(database, "sqlite", RolloutPolicy{GroupID: 1, GateEnabled: false, PromotionPercent: 100})

	dec, err := PullGateDecision(database, "a1")
	if err != nil {
		t.Fatalf("PullGateDecision: %v", err)
	}
	if dec.Blocked || dec.State != GateStateOpen {
		t.Fatalf("expected open for disabled gate, got blocked=%v state=%s", dec.Blocked, dec.State)
	}
}

// TestPullGateDecision_ForcedOpenIsNotBlocked verifies a forced-open persisted
// state is served as open (not blocked).
func TestPullGateDecision_ForcedOpenIsNotBlocked(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedConfig(t, database, "cfg", "mof")
	seedGroup(t, database, 1, "A")
	rolloutSeedAgent(t, database, "a1", "SRV-01", "cfg", "", "Success")
	assignAgent(t, database, "a1", 1)
	_ = setGroupGateState(database, "sqlite", GroupGate{GroupID: 1, State: GateStateForcedOpen, Percent: 100})

	dec, err := PullGateDecision(database, "a1")
	if err != nil {
		t.Fatalf("PullGateDecision: %v", err)
	}
	if dec.Blocked || dec.State != GateStateForcedOpen {
		t.Fatalf("expected forced_open not blocked, got blocked=%v state=%s", dec.Blocked, dec.State)
	}
}

// TestPullGateDecision_OrphanFromPersisted verifies the orphan ring is decided from
// the persisted gate states of real gated rings (open when all open, blocked when
// one is closed).
func TestPullGateDecision_OrphanFromPersisted(t *testing.T) {
	t.Run("open when all gated rings open", func(t *testing.T) {
		database := setupRolloutDB(t)
		setRolloutMaster(t, database, true)
		seedGroup(t, database, 1, "A")
		_ = setGroupGateState(database, "sqlite", GroupGate{GroupID: 1, State: GateStateOpen, Percent: 100})
		rolloutSeedAgent(t, database, "orphan", "SRV-ORPHAN", "", "", "Success")

		dec, err := PullGateDecision(database, "orphan")
		if err != nil {
			t.Fatalf("PullGateDecision: %v", err)
		}
		if dec.Blocked {
			t.Fatalf("expected orphan open, got blocked (%s)", dec.Reason)
		}
	})

	t.Run("blocked when a gated ring is closed", func(t *testing.T) {
		database := setupRolloutDB(t)
		setRolloutMaster(t, database, true)
		seedGroup(t, database, 1, "A")
		_ = setGroupGateState(database, "sqlite", GroupGate{GroupID: 1, State: GateStateClosed, Percent: 0})
		rolloutSeedAgent(t, database, "orphan", "SRV-ORPHAN", "", "", "Success")

		dec, err := PullGateDecision(database, "orphan")
		if err != nil {
			t.Fatalf("PullGateDecision: %v", err)
		}
		if !dec.Blocked || dec.GroupName != "Orphaned" {
			t.Fatalf("expected orphan blocked, got blocked=%v group=%s", dec.Blocked, dec.GroupName)
		}
	})
}

// TestResolveAgentGroupCached_LazyFill verifies the first resolution resolves the
// live rules and writes the cache, and that a subsequent read returns the cached
// group id.
func TestResolveAgentGroupCached_LazyFill(t *testing.T) {
	database := setupRolloutDB(t)
	seedGroup(t, database, 1, "A")
	rolloutSeedAgent(t, database, "a1", "SRV-01", "", "", "Success")
	assignAgent(t, database, "a1", 1)

	resolved, err := resolveAgentGroupCached(database, "a1")
	if err != nil {
		t.Fatalf("resolveAgentGroupCached: %v", err)
	}
	if resolved == nil || resolved.ID != 1 {
		t.Fatalf("expected group 1, got %+v", resolved)
	}
	gid, ok, err := effectiveGroupID(database, "a1")
	if err != nil || !ok || gid != 1 {
		t.Fatalf("expected cached effective_group_id=1, got id=%d ok=%v err=%v", gid, ok, err)
	}
}

// TestRefreshMembershipCache_Incremental verifies the monitor refresh only writes
// rows whose value changed and picks up a newly added member.
func TestRefreshMembershipCache_Incremental(t *testing.T) {
	database := setupRolloutDB(t)
	seedGroup(t, database, 1, "A")
	rolloutSeedAgent(t, database, "a1", "SRV-01", "", "", "Success")
	rolloutSeedAgent(t, database, "a2", "DB-01", "", "", "Success")
	// Assign via the raw table (NOT assignAgent, which would pre-populate the
	// cache) so the refresh has a stale/missing cache to fix.
	mustAssignRaw(t, database, "a1", 1)
	// a2 not assigned to any group -> orphan (cache stays NULL).

	count, err := refreshMembershipCache(database, 100)
	if err != nil {
		t.Fatalf("refreshMembershipCache: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected 1 write (a1 -> group), got %d writes", count)
	}
	if gid, ok, _ := effectiveGroupID(database, "a1"); !ok || gid != 1 {
		t.Fatalf("expected a1 cached to group 1, got id=%d ok=%v", gid, ok)
	}
	if gid, ok, _ := effectiveGroupID(database, "a2"); ok {
		t.Fatalf("expected a2 to stay uncached (orphan), got id=%d", gid)
	}

	// A second refresh with no changes writes nothing.
	count, err = refreshMembershipCache(database, 100)
	if err != nil || count != 0 {
		t.Fatalf("expected 0 writes on steady fleet, got %d err=%v", count, err)
	}

	// A newly added member is picked up (cache still missing for it).
	rolloutSeedAgent(t, database, "a3", "SRV-03", "", "", "Success")
	mustAssignRaw(t, database, "a3", 1)
	count, err = refreshMembershipCache(database, 100)
	if err != nil {
		t.Fatalf("refreshMembershipCache: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected 1 write for new member a3, got %d", count)
	}
	if gid, ok, _ := effectiveGroupID(database, "a3"); !ok || gid != 1 {
		t.Fatalf("expected a3 cached to group 1, got id=%d ok=%v", gid, ok)
	}
}

// TestComputeGroupProgressAggregated verifies the aggregated per-ring query
// reproduces the expected applied/validated/failed/total/missing semantics over
// the cached membership.
func TestComputeGroupProgressAggregated(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	ck := seedConfig(t, database, "cfg", "mof-content")
	// applied+Success -> validated
	rolloutSeedAgent(t, database, "a1", "NODE-A1", "cfg", ck, "Success")
	assignAgent(t, database, "a1", 1)
	// applied+Failure -> applied, not validated, not missing, failed
	rolloutSeedAgent(t, database, "a2", "NODE-A2", "cfg", ck, "Failure")
	assignAgent(t, database, "a2", 1)
	// not applied -> missing
	rolloutSeedAgent(t, database, "a3", "NODE-A3", "cfg", "", "")
	assignAgent(t, database, "a3", 1)
	// no config at all -> missing (fallback to node name)
	rolloutSeedAgent(t, database, "a4", "NODE-A4", "", "", "")
	assignAgent(t, database, "a4", 1)
	// maintenance member excluded from the denominator
	rolloutSeedAgent(t, database, "a5", "NODE-A5", "cfg", ck, "Success")
	assignAgent(t, database, "a5", 1)
	if _, err := database.Exec(`UPDATE agents SET maintenance = 1 WHERE agent_id = 'a5'`); err != nil {
		t.Fatalf("set maintenance: %v", err)
	}

	p, err := ComputeGroupProgress(database, 1)
	if err != nil {
		t.Fatalf("ComputeGroupProgress: %v", err)
	}
	if p.Total != 4 || p.Applied != 2 || p.Validated != 1 || p.Failed != 1 {
		t.Fatalf("unexpected progress: %+v (want total=4 applied=2 validated=1 failed=1)", p)
	}
	// Missing mirrors the original semantics: every member that is not validated,
	// including applied-but-not-Success (a2) and applied-config-missing (a3, a4).
	if len(p.Missing) != 3 {
		t.Fatalf("expected 3 missing (a2, a3, a4), got %v", p.Missing)
	}
}

// mustAssignRaw inserts a forced group assignment without populating the cached
// effective group, so tests can verify the refresh fixes a missing cache.
func mustAssignRaw(t *testing.T, database *sql.DB, agentID string, groupID int64) {
	t.Helper()
	if _, err := database.Exec(`INSERT INTO agent_group_assignments (agent_id, group_id) VALUES (?, ?)`, agentID, groupID); err != nil {
		t.Fatalf("assign %s -> %d: %v", agentID, groupID, err)
	}
}

// ---------------------------------------------------------------------------
// Partie B.2 — pause globale
// ---------------------------------------------------------------------------

// TestPullGateDecision_Paused verifies that a global pause blocks a real ring and
// the orphan ring with the "paused" state.
func TestPullGateDecision_Paused(t *testing.T) {
	t.Run("real ring", func(t *testing.T) {
		database := setupRolloutDB(t)
		setRolloutMaster(t, database, true)
		seedConfig(t, database, "cfg", "mof")
		seedGroup(t, database, 1, "A")
		rolloutSeedAgent(t, database, "a1", "SRV-01", "cfg", "", "Success")
		assignAgent(t, database, "a1", 1)
		// Persisted gate open; only the pause should hold it back.
		_ = setGroupGateState(database, "sqlite", GroupGate{GroupID: 1, State: GateStateOpen, Percent: 100})
		if err := SetGroupDeploymentPaused(database, "sqlite", true); err != nil {
			t.Fatalf("pause: %v", err)
		}

		dec, err := PullGateDecision(database, "a1")
		if err != nil {
			t.Fatalf("PullGateDecision: %v", err)
		}
		if !dec.Blocked || dec.State != GateStatePaused {
			t.Fatalf("expected paused/blocked, got blocked=%v state=%s", dec.Blocked, dec.State)
		}
		if !GroupDeploymentPaused(database) {
			t.Fatalf("GroupDeploymentPaused = false, want true")
		}
	})

	t.Run("orphan", func(t *testing.T) {
		database := setupRolloutDB(t)
		setRolloutMaster(t, database, true)
		seedGroup(t, database, 1, "A")
		_ = setGroupGateState(database, "sqlite", GroupGate{GroupID: 1, State: GateStateOpen, Percent: 100})
		rolloutSeedAgent(t, database, "orphan", "SRV-ORPHAN", "", "", "Success")
		if err := SetGroupDeploymentPaused(database, "sqlite", true); err != nil {
			t.Fatalf("pause: %v", err)
		}

		dec, err := PullGateDecision(database, "orphan")
		if err != nil {
			t.Fatalf("PullGateDecision: %v", err)
		}
		if !dec.Blocked || dec.State != GateStatePaused {
			t.Fatalf("expected orphan paused/blocked, got blocked=%v state=%s", dec.Blocked, dec.State)
		}
	})
}

// TestPullGateDecision_PauseRespectsForceAndFreeze verifies the precedence
// force > per-ring freeze > pause: a forced-open or manually frozen ring is NOT
// overridden by a global pause.
func TestPullGateDecision_PauseRespectsForceAndFreeze(t *testing.T) {
	t.Run("forced_open wins", func(t *testing.T) {
		database := setupRolloutDB(t)
		setRolloutMaster(t, database, true)
		seedGroup(t, database, 1, "A")
		rolloutSeedAgent(t, database, "a1", "SRV-01", "", "", "Success")
		assignAgent(t, database, "a1", 1)
		_ = setGroupGateState(database, "sqlite", GroupGate{GroupID: 1, State: GateStateForcedOpen, Percent: 100, ForcedVersion: "v1"})
		if err := SetGroupDeploymentPaused(database, "sqlite", true); err != nil {
			t.Fatalf("pause: %v", err)
		}
		dec, err := PullGateDecision(database, "a1")
		if err != nil {
			t.Fatalf("PullGateDecision: %v", err)
		}
		if dec.Blocked || dec.State != GateStateForcedOpen {
			t.Fatalf("expected forced_open wins over pause, got blocked=%v state=%s", dec.Blocked, dec.State)
		}
	})

	t.Run("frozen wins", func(t *testing.T) {
		database := setupRolloutDB(t)
		setRolloutMaster(t, database, true)
		seedGroup(t, database, 1, "A")
		rolloutSeedAgent(t, database, "a1", "SRV-01", "", "", "Success")
		assignAgent(t, database, "a1", 1)
		_ = setGroupGateState(database, "sqlite", GroupGate{GroupID: 1, State: GateStateFrozen, Percent: 0, FrozenManually: true})
		if err := SetGroupDeploymentPaused(database, "sqlite", true); err != nil {
			t.Fatalf("pause: %v", err)
		}
		dec, err := PullGateDecision(database, "a1")
		if err != nil {
			t.Fatalf("PullGateDecision: %v", err)
		}
		if dec.State != GateStateFrozen {
			t.Fatalf("expected frozen state preserved, got %s", dec.State)
		}
	})
}

// TestRolloutMembershipRefreshBatch verifies the DB-backed batch config: default
// when unset, and the persisted value when set.
func TestRolloutMembershipRefreshBatch(t *testing.T) {
	database := setupRolloutDB(t)
	if got := RolloutMembershipRefreshBatch(database); got != defaultMembershipRefreshBatch {
		t.Fatalf("default batch = %d, want %d", got, defaultMembershipRefreshBatch)
	}
	if err := SetRolloutMembershipRefreshBatch(database, "sqlite", 2500); err != nil {
		t.Fatalf("set batch: %v", err)
	}
	if got := RolloutMembershipRefreshBatch(database); got != 2500 {
		t.Fatalf("batch = %d, want 2500", got)
	}
	// A non-positive value falls back to the default.
	if err := SetRolloutMembershipRefreshBatch(database, "sqlite", -5); err != nil {
		t.Fatalf("set batch: %v", err)
	}
	if got := RolloutMembershipRefreshBatch(database); got != defaultMembershipRefreshBatch {
		t.Fatalf("batch = %d, want %d", got, defaultMembershipRefreshBatch)
	}
}

// ---------------------------------------------------------------------------
// Partie B.1 — fenêtre version-scoped
// ---------------------------------------------------------------------------

// TestDeploymentWindowLifecycle verifies the window opens on a version change and
// closes when the ring reaches its target or is frozen.
func TestDeploymentWindowLifecycle(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedConfig(t, database, "cfg", "mof-content")
	seedGroup(t, database, 1, "A")
	rolloutSeedAgent(t, database, "a1", "SRV-01", "cfg", "", "Success")
	rolloutSeedAgent(t, database, "a2", "SRV-02", "cfg", "", "Success")
	assignAgent(t, database, "a1", 1)
	assignAgent(t, database, "a2", 1)

	// Version change with an in-progress (closed) gate -> window opens and pins.
	_ = setGroupGateState(database, "sqlite", GroupGate{GroupID: 1, State: GateStateClosed, Percent: 0})
	v := currentGroupVersion(database, 1)
	if v == "" {
		t.Fatalf("empty current version")
	}
	prev, _ := GetGroupGate(database, 1)
	if err := reconcileDeploymentWindow(database, "sqlite", 1, v, prev); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	pinnedV, active, err := deploymentWindowActive(database, 1)
	if err != nil || !active || pinnedV != v {
		t.Fatalf("expected open window with version %s, got active=%v pinned=%s err=%v", v, active, pinnedV, err)
	}
	var n int
	if err := database.QueryRow(`SELECT COUNT(*) FROM ring_deployment_members WHERE group_id = 1 AND version = ?`, v).Scan(&n); err != nil {
		t.Fatalf("count pinned: %v", err)
	}
	if n != 2 {
		t.Fatalf("expected 2 pinned members, got %d", n)
	}
	// Pinned set is stable even if a member's membership changes.
	assignAgent(t, database, "a3", 1) // a3 not seeded — should not affect the pinned set
	if _, err := database.Exec(`DELETE FROM agent_group_assignments WHERE agent_id = 'a2'`); err != nil {
		t.Fatalf("remove a2 assignment: %v", err)
	}
	_ = setAgentEffectiveGroup(database, "a2", nil)
	p, err := computeGroupProgressAggregated(database, 1)
	if err != nil {
		t.Fatalf("progress: %v", err)
	}
	if p.Total != 2 {
		t.Fatalf("pinned denominator should stay 2, got %d", p.Total)
	}

	// Reaching the target (open) closes the window.
	if err := reconcileDeploymentWindow(database, "sqlite", 1, v, GroupGate{State: GateStateOpen, DeployingVersion: v}); err != nil {
		t.Fatalf("reconcile open: %v", err)
	}
	if _, active, _ := deploymentWindowActive(database, 1); active {
		t.Fatalf("expected window closed after reaching target")
	}

	// Re-opening: a new version after the previous deployment pins the new set.
	if err := reconcileDeploymentWindow(database, "sqlite", 1, v, GroupGate{State: GateStateClosed, DeployingVersion: ""}); err != nil {
		t.Fatalf("reconcile reopen: %v", err)
	}
	if _, active, _ := deploymentWindowActive(database, 1); !active {
		t.Fatalf("expected window re-opened on version change")
	}
}

// TestRunRolloutMonitor_PinsWindow verifies the monitor reconciles the window for
// a gated ring (opens for an in-progress version, computes the gate, persists).
func TestRunRolloutMonitor_PinsWindow(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedConfig(t, database, "cfg", "mof-content")
	seedGroup(t, database, 1, "A")
	rolloutSeedAgent(t, database, "a1", "SRV-01", "cfg", "", "Success")
	assignAgent(t, database, "a1", 1)

	if _, err := RunRolloutMonitor(database, "sqlite"); err != nil {
		t.Fatalf("RunRolloutMonitor: %v", err)
	}
	gate, err := GetGroupGate(database, 1)
	if err != nil {
		t.Fatalf("GetGroupGate: %v", err)
	}
	if gate.DeployingVersion == "" {
		t.Fatalf("expected deploying_version set by the monitor after a version change")
	}
	if _, active, _ := deploymentWindowActive(database, 1); !active {
		t.Fatalf("expected an open deployment window after the monitor tick")
	}
}

// ---------------------------------------------------------------------------
// R10 — persisted gate decision staleness / version freshness
// ---------------------------------------------------------------------------

// TestPullGateDecision_StaleOpenDecisionIsBlocked verifies that an OPEN persisted
// decision older than the staleness bound is served as blocked (fail closed)
// rather than releasing the ring indefinitely (R10). The bound is twice the
// configured monitor interval (2 minutes in tests, where the config is absent).
func TestPullGateDecision_StaleOpenDecisionIsBlocked(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedConfig(t, database, "cfg", "mof-content")
	seedGroup(t, database, 1, "A")
	rolloutSeedAgent(t, database, "a1", "SRV-01", "cfg", "", "Success")
	assignAgent(t, database, "a1", 1)
	// Persist an OPEN decision for the current revision, then backdate it well
	// beyond the staleness bound (so the revision check — which would otherwise
	// pass — is not what triggers the block).
	_ = setGroupGateState(database, "sqlite", GroupGate{GroupID: 1, State: GateStateOpen, Percent: 100})
	old := time.Now().UTC().Add(-30 * time.Minute).Format("2006-01-02 15:04:05")
	if _, err := database.Exec(`UPDATE group_gate SET updated_at = ? WHERE group_id = 1`, old); err != nil {
		t.Fatalf("backdate gate: %v", err)
	}

	dec, err := PullGateDecision(database, "a1")
	if err != nil {
		t.Fatalf("PullGateDecision: %v", err)
	}
	if !dec.Blocked || dec.State != GateStateError {
		t.Fatalf("expected a stale open decision to be blocked as error, got blocked=%v state=%s reason=%s", dec.Blocked, dec.State, dec.Reason)
	}
}

// TestPullGateDecision_VersionChangeBlocksOpen verifies that a persisted OPEN
// decision computed for an older configuration revision is served as blocked
// (fail closed) once a config is published (revision bumped), until the monitor
// re-evaluates the ring (R10). This is the window in which a downstream ring
// would otherwise receive the new version before the upstream ring is validated.
func TestPullGateDecision_VersionChangeBlocksOpen(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedConfig(t, database, "cfg", "mof-content-v1")
	seedGroup(t, database, 1, "A")
	rolloutSeedAgent(t, database, "a1", "SRV-01", "cfg", "", "Success")
	assignAgent(t, database, "a1", 1)
	if rev := currentConfigRevision(database); rev != 0 {
		t.Fatalf("expected revision 0 before any publish, got %d", rev)
	}
	_ = setGroupGateState(database, "sqlite", GroupGate{GroupID: 1, State: GateStateOpen, Percent: 100})

	// While the config revision is unchanged, the open decision holds.
	dec, err := PullGateDecision(database, "a1")
	if err != nil {
		t.Fatalf("PullGateDecision: %v", err)
	}
	if dec.Blocked {
		t.Fatalf("expected open before the version change, got blocked: %s", dec.Reason)
	}

	// Publish a new version: bump the global configuration revision (what the
	// publish path does). The persisted decision is now for the old revision.
	if _, err := BumpConfigRevision(database); err != nil {
		t.Fatalf("BumpConfigRevision: %v", err)
	}
	if rev := currentConfigRevision(database); rev != 1 {
		t.Fatalf("expected revision 1 after publish, got %d", rev)
	}

	dec, err = PullGateDecision(database, "a1")
	if err != nil {
		t.Fatalf("PullGateDecision: %v", err)
	}
	if !dec.Blocked || dec.State != GateStateError || !strings.Contains(dec.Reason, "different configuration version") {
		t.Fatalf("expected the old-revision open decision to be blocked, got blocked=%v state=%s reason=%s", dec.Blocked, dec.State, dec.Reason)
	}

	// The monitor re-evaluates and stamps the current revision, resolving the
	// mismatch (self-heal). Whether the ring ends up open or closed is the gate's
	// business; what matters here is that the revision is no longer stale.
	if _, err := RunRolloutMonitor(database, "sqlite"); err != nil {
		t.Fatalf("RunRolloutMonitor: %v", err)
	}
	gate, err := GetGroupGate(database, 1)
	if err != nil {
		t.Fatalf("GetGroupGate: %v", err)
	}
	if gate.ConfigRevision != 1 {
		t.Fatalf("expected the monitor to refresh the gate to revision 1, got %d", gate.ConfigRevision)
	}
	dec, err = PullGateDecision(database, "a1")
	if err != nil {
		t.Fatalf("PullGateDecision: %v", err)
	}
	if strings.Contains(dec.Reason, "different configuration version") {
		t.Fatalf("expected the revision mismatch to be resolved after the monitor tick, got reason=%s", dec.Reason)
	}
}

// TestPullGateDecision_OrphanBlocksOnStaleOpen verifies the orphan ring does not
// open when a gated ring is persisted open but its decision is stale (R10): the
// cached membership for the dependent ring must not bypass the freshness check.
func TestPullGateDecision_OrphanBlocksOnStaleOpen(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedConfig(t, database, "cfg", "mof-content")
	seedGroup(t, database, 1, "A")
	rolloutSeedAgent(t, database, "a1", "SRV-01", "cfg", "", "Success")
	assignAgent(t, database, "a1", 1)
	_ = setGroupGateState(database, "sqlite", GroupGate{GroupID: 1, State: GateStateOpen, Percent: 100})
	old := time.Now().UTC().Add(-30 * time.Minute).Format("2006-01-02 15:04:05")
	if _, err := database.Exec(`UPDATE group_gate SET updated_at = ? WHERE group_id = 1`, old); err != nil {
		t.Fatalf("backdate gate: %v", err)
	}
	rolloutSeedAgent(t, database, "orphan", "SRV-ORPHAN", "", "", "Success")

	dec, err := PullGateDecision(database, "orphan")
	if err != nil {
		t.Fatalf("PullGateDecision: %v", err)
	}
	if !dec.Blocked || dec.GroupName != "Orphaned" {
		t.Fatalf("expected orphan blocked by a stale gated ring, got blocked=%v group=%s", dec.Blocked, dec.GroupName)
	}
}

// TestPullGateDecision_OrphanBlocksOnRevisionMismatch verifies the orphan ring
// does not open when a gated ring is persisted open for a configuration revision
// older than the current one (a publish happened but the monitor has not
// re-evaluated): the orphan ring must not release a newer version (R10).
func TestPullGateDecision_OrphanBlocksOnRevisionMismatch(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedConfig(t, database, "cfg", "mof-content")
	seedGroup(t, database, 1, "A")
	rolloutSeedAgent(t, database, "a1", "SRV-01", "cfg", "", "Success")
	assignAgent(t, database, "a1", 1)
	_ = setGroupGateState(database, "sqlite", GroupGate{GroupID: 1, State: GateStateOpen, Percent: 100})
	// Publish a new version: the persisted open decision for ring 1 is now stale.
	if _, err := BumpConfigRevision(database); err != nil {
		t.Fatalf("BumpConfigRevision: %v", err)
	}
	rolloutSeedAgent(t, database, "orphan", "SRV-ORPHAN", "", "", "Success")

	dec, err := PullGateDecision(database, "orphan")
	if err != nil {
		t.Fatalf("PullGateDecision: %v", err)
	}
	if !dec.Blocked || dec.GroupName != "Orphaned" || !strings.Contains(dec.Reason, "gated ring id=1") {
		t.Fatalf("expected orphan blocked by a revision-stale gated ring, got blocked=%v group=%s reason=%s", dec.Blocked, dec.GroupName, dec.Reason)
	}
}

// TestRunRolloutMonitor_ContinuesAfterBlockedRing verifies the monitor does not
// stop at the first blocked ring: it refreshes and persists a decision for every
// gated ring in the same tick, so a later (healthy) ring is not left stale
// (R10).
func TestRunRolloutMonitor_ContinuesAfterBlockedRing(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	// Ring 1 "A" is in manual promotion mode -> stays closed until an admin
	// approves it, so it is a "blocked" ring.
	seedGroup(t, database, 1, "A")
	seedGroup(t, database, 2, "B")
	ck := seedConfig(t, database, "cfg", "mof-content")
	rolloutSeedAgent(t, database, "a1", "SRV-A", "cfg", ck, "Success")
	assignAgent(t, database, "a1", 1)
	_ = SaveRolloutPolicy(database, "sqlite", RolloutPolicy{GroupID: 1, GateEnabled: true, PromotionMode: "manual", PromotionPercent: 100})
	// Ring 2 "B" is automatic with a fully validated member -> open.
	rolloutSeedAgent(t, database, "b1", "SRV-B", "cfg", ck, "Success")
	assignAgent(t, database, "b1", 2)

	if _, err := RunRolloutMonitor(database, "sqlite"); err != nil {
		t.Fatalf("RunRolloutMonitor: %v", err)
	}
	// Both rings must have been evaluated and persisted (the tick did not stop at
	// the first, blocked ring).
	g1, err := GetGroupGate(database, 1)
	if err != nil {
		t.Fatalf("GetGroupGate 1: %v", err)
	}
	g2, err := GetGroupGate(database, 2)
	if err != nil {
		t.Fatalf("GetGroupGate 2: %v", err)
	}
	if g1.State != GateStateManualWait {
		t.Fatalf("expected group 1 manual_wait (blocked), got %s", g1.State)
	}
	if g2.State != GateStateOpen {
		t.Fatalf("expected group 2 open (refreshed after the blocked ring), got %s", g2.State)
	}
}
