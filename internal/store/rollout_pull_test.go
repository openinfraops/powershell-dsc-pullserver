package store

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

	resolved, quarantined, err := resolveAgentGroupCached(database, "a1")
	if err != nil {
		t.Fatalf("resolveAgentGroupCached: %v", err)
	}
	if resolved == nil || resolved.ID != 1 {
		t.Fatalf("expected group 1, got %+v", resolved)
	}
	if quarantined {
		t.Fatalf("expected agent not quarantined")
	}
	gid, q, present, err := membershipCacheState(database, "a1")
	if err != nil || !present || gid == nil || *gid != 1 {
		t.Fatalf("expected cached effective_group_id=1, got id=%v present=%v err=%v", gid, present, err)
	}
	if q {
		t.Fatalf("expected quarantined=0, got 1")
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
	// a1 is force-assigned to group 1 (one write); a2 has no tag (R3), so it is
	// quarantined and its quarantine flag is written (a second write).
	if count != 2 {
		t.Fatalf("expected 2 writes (a1 -> group, a2 -> quarantine), got %d writes", count)
	}
	if gid, q, present, _ := membershipCacheState(database, "a1"); !present || gid == nil || *gid != 1 || q {
		t.Fatalf("expected a1 cached to group 1 (not quarantined), got id=%v q=%v present=%v", gid, q, present)
	}
	if gid, q, present, _ := membershipCacheState(database, "a2"); !present || gid != nil || !q {
		t.Fatalf("expected a2 quarantined (no tag, no group), got id=%v q=%v present=%v", gid, q, present)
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
	if gid, q, present, _ := membershipCacheState(database, "a3"); !present || gid == nil || *gid != 1 || q {
		t.Fatalf("expected a3 cached to group 1, got id=%v q=%v present=%v", gid, q, present)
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
		if on, err := RolloutPauseSwitch(database); err != nil || !on {
			t.Fatalf("RolloutPauseSwitch = false, want true")
		}
	})

	t.Run("orphan", func(t *testing.T) {
		database := setupRolloutDB(t)
		setRolloutMaster(t, database, true)
		seedGroup(t, database, 1, "A")
		_ = setGroupGateState(database, "sqlite", GroupGate{GroupID: 1, State: GateStateOpen, Percent: 100})
		rolloutSeedAgent(t, database, "orphan", "SRV-ORPHAN", "", "", "Success")
		// R3 — an orphan is a node that carries a tag but matches no rule. An
		// untagged node is quarantined instead (blocked, never served), so tag it
		// with a value that matches no rule to keep it an orphan.
		if err := SetAgentTag(database, "sqlite", "orphan", "env", "staging"); err != nil {
			t.Fatalf("tag: %v", err)
		}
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
	_ = setAgentEffectiveGroup(database, "a2", nil, false)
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

// ---------------------------------------------------------------------------
// R3 — quarantine (no-tag) membership
// ---------------------------------------------------------------------------

// TestResolveAgentMembership_Untagged_Quarantined verifies that a node with no
// tag, no forced assignment and no matching rule is quarantined (not orphaned).
func TestResolveAgentMembership_Untagged_Quarantined(t *testing.T) {
	database := setupRolloutDB(t)
	rolloutSeedAgent(t, database, "a1", "SRV-01", "", "", "Success")
	g, q, err := resolveAgentMembership(database, "a1")
	if err != nil {
		t.Fatalf("resolveAgentMembership: %v", err)
	}
	if g != nil || !q {
		t.Fatalf("expected quarantined (no group), got g=%+v quarantined=%v", g, q)
	}
	if !IsAgentQuarantined(database, "a1") {
		t.Fatalf("expected IsAgentQuarantined = true")
	}
	if IsAgentOrphaned(database, "a1") {
		t.Fatalf("an untagged node must not be reported orphaned")
	}
}

// TestAgentQuarantineState_Untagged_Quarantined verifies that the error-returning
// variant reports an untagged node as quarantined with no error (F9).
func TestAgentQuarantineState_Untagged_Quarantined(t *testing.T) {
	database := setupRolloutDB(t)
	rolloutSeedAgent(t, database, "a1", "SRV-01", "", "", "Success")
	q, err := AgentQuarantineState(database, "a1")
	if err != nil {
		t.Fatalf("AgentQuarantineState: %v", err)
	}
	if !q {
		t.Fatalf("expected quarantined = true")
	}
}

// TestAgentQuarantineState_Tagged_NotQuarantined verifies that a tagged node is
// reported not quarantined (F9).
func TestAgentQuarantineState_Tagged_NotQuarantined(t *testing.T) {
	database := setupRolloutDB(t)
	rolloutSeedAgent(t, database, "a1", "SRV-01", "", "", "Success")
	if err := SetAgentTag(database, "sqlite", "a1", "env", "staging"); err != nil {
		t.Fatalf("tag: %v", err)
	}
	q, err := AgentQuarantineState(database, "a1")
	if err != nil {
		t.Fatalf("AgentQuarantineState: %v", err)
	}
	if q {
		t.Fatalf("expected quarantined = false for a tagged node")
	}
}

// TestAgentQuarantineState_LegacyMissingTables_NotQuarantined verifies that a
// database that predates the quarantine feature (no membership tables) is treated
// as "not quarantined" rather than an error, so a legacy fleet keeps working
// while still failing closed on a genuine error (F9).
func TestAgentQuarantineState_LegacyMissingTables_NotQuarantined(t *testing.T) {
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { database.Close() })
	if _, err := database.Exec(`CREATE TABLE agents (agent_id TEXT PRIMARY KEY, node_name TEXT)`); err != nil {
		t.Fatalf("create agents: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name) VALUES ('a1', 'SRV-01')`); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	q, err := AgentQuarantineState(database, "a1")
	if err != nil {
		t.Fatalf("expected no error for a legacy schema, got %v", err)
	}
	if q {
		t.Fatalf("expected quarantined = false on a legacy schema")
	}
}

// TestAgentQuarantineState_ClosedDB_Errors verifies that a genuine database
// failure surfaces an error (not a silent "not quarantined"), so a serving path
// can fail closed (F9).
func TestAgentQuarantineState_ClosedDB_Errors(t *testing.T) {
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if _, err := database.Exec(`CREATE TABLE agents (agent_id TEXT PRIMARY KEY)`); err != nil {
		t.Fatalf("create agents: %v", err)
	}
	database.Close()
	_, err = AgentQuarantineState(database, "a1")
	if err == nil {
		t.Fatalf("expected an error on a closed database")
	}
}

// TestResolveAgentMembership_TaggedNoRule_Orphaned verifies that a node carrying
// at least one tag but matching no rule is orphaned (served last), not quarantined.
func TestResolveAgentMembership_TaggedNoRule_Orphaned(t *testing.T) {
	database := setupRolloutDB(t)
	rolloutSeedAgent(t, database, "a1", "SRV-01", "", "", "Success")
	if err := SetAgentTag(database, "sqlite", "a1", "env", "staging"); err != nil {
		t.Fatalf("tag: %v", err)
	}
	g, q, err := resolveAgentMembership(database, "a1")
	if err != nil {
		t.Fatalf("resolveAgentMembership: %v", err)
	}
	if g != nil || q {
		t.Fatalf("expected orphan (no group, not quarantined), got g=%+v quarantined=%v", g, q)
	}
	if !IsAgentOrphaned(database, "a1") {
		t.Fatalf("expected IsAgentOrphaned = true")
	}
	if IsAgentQuarantined(database, "a1") {
		t.Fatalf("a tagged node must not be reported quarantined")
	}
}

// TestResolveAgentMembership_TaggedRule_Group verifies that a node matching a
// tag+name ("both") rule resolves to that group and is not quarantined.
func TestResolveAgentMembership_TaggedRule_Group(t *testing.T) {
	database := setupRolloutDB(t)
	seedGroup(t, database, 1, "A")
	if _, err := CreateGroupRule(database, 1, "both", "^SRV-", "env", "prod", 0, true); err != nil {
		t.Fatalf("rule: %v", err)
	}
	rolloutSeedAgent(t, database, "a1", "SRV-01", "", "", "Success")
	if err := SetAgentTag(database, "sqlite", "a1", "env", "prod"); err != nil {
		t.Fatalf("tag: %v", err)
	}
	g, q, err := resolveAgentMembership(database, "a1")
	if err != nil {
		t.Fatalf("resolveAgentMembership: %v", err)
	}
	if g == nil || g.ID != 1 || q {
		t.Fatalf("expected group 1, got g=%+v quarantined=%v", g, q)
	}
}

// TestPullGateDecision_Quarantined_Blocked verifies that a quarantined node is
// blocked at the pull with the Quarantine group name, so it is not served a MOF.
func TestPullGateDecision_Quarantined_Blocked(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	rolloutSeedAgent(t, database, "a1", "SRV-01", "", "", "Success")
	// Simulate the registration/monitor writing the quarantine flag for a node
	// with no tag.
	if err := SetAgentQuarantine(database, "a1", true); err != nil {
		t.Fatalf("SetAgentQuarantine: %v", err)
	}
	dec, err := PullGateDecision(database, "a1")
	if err != nil {
		t.Fatalf("PullGateDecision: %v", err)
	}
	if !dec.Blocked || dec.GroupName != QuarantineGroupName {
		t.Fatalf("expected quarantined node blocked (group=%s), got blocked=%v group=%s state=%s",
			QuarantineGroupName, dec.Blocked, dec.GroupName, dec.State)
	}
}

// TestPullGateDecision_Quarantined_BlockedEvenWhenMasterOff verifies that the
// quarantine policy is not scoped to the rollout master switch: an untagged node
// is never served, even when the rollout is off.
func TestPullGateDecision_Quarantined_BlockedEvenWhenMasterOff(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, false)
	seedGroup(t, database, 1, "A")
	rolloutSeedAgent(t, database, "a1", "SRV-01", "", "", "Success")
	if err := SetAgentQuarantine(database, "a1", true); err != nil {
		t.Fatalf("SetAgentQuarantine: %v", err)
	}
	dec, err := PullGateDecision(database, "a1")
	if err != nil {
		t.Fatalf("PullGateDecision: %v", err)
	}
	if !dec.Blocked {
		t.Fatalf("expected quarantined node blocked even with master off, got blocked=%v", dec.Blocked)
	}
}

// TestQuarantineGroupAndListing verifies the virtual Quarantine group and its
// member listing: untagged nodes are quarantined, tagged nodes with no rule are
// orphaned.
func TestQuarantineGroupAndListing(t *testing.T) {
	database := setupRolloutDB(t)
	rolloutSeedAgent(t, database, "q1", "Q-01", "", "", "Success")
	rolloutSeedAgent(t, database, "q2", "Q-02", "", "", "Success")
	rolloutSeedAgent(t, database, "o1", "O-01", "", "", "Success")
	if err := SetAgentTag(database, "sqlite", "o1", "env", "staging"); err != nil {
		t.Fatalf("tag: %v", err)
	}

	if n, err := CountQuarantinedAgents(database); err != nil || n != 2 {
		t.Fatalf("CountQuarantinedAgents = %d, %v; want 2", n, err)
	}
	if n, err := CountOrphanedAgents(database); err != nil || n != 1 {
		t.Fatalf("CountOrphanedAgents = %d, %v; want 1", n, err)
	}
	qg, err := QuarantineGroup(database)
	if err != nil {
		t.Fatalf("QuarantineGroup: %v", err)
	}
	if qg.ID != QuarantineGroupID || !qg.Quarantine || qg.Name != QuarantineGroupName || qg.MemberCount != 2 {
		t.Fatalf("unexpected Quarantine group: %+v", qg)
	}
	ids, err := ListQuarantinedAgentIDs(database)
	if err != nil {
		t.Fatalf("ListQuarantinedAgentIDs: %v", err)
	}
	if len(ids) != 2 || ids[0] != "q1" || ids[1] != "q2" {
		t.Fatalf("expected quarantined [q1 q2], got %v", ids)
	}
}

// TestSetAgentGroup_RefreshesQuarantineCache verifies that forcing a quarantined
// node into a ring immediately clears its quarantine flag (so it can be served),
// and that unforcing a tagless node immediately re-quarantines it — without
// waiting for the monitor refresh. This is the admin escape hatch for a node that
// was auto-quarantined at registration (R3).
func TestSetAgentGroup_RefreshesQuarantineCache(t *testing.T) {
	database := setupRolloutDB(t)
	// Master off: an OPEN decision is returned for any non-quarantined node, so
	// the test isolates quarantine from the rollout gate.
	setRolloutMaster(t, database, false)
	seedGroup(t, database, 1, "A")
	rolloutSeedAgent(t, database, "a1", "SRV-01", "", "", "Success")

	// Registration quarantines a tagless node.
	if err := SetAgentQuarantine(database, "a1", true); err != nil {
		t.Fatalf("SetAgentQuarantine: %v", err)
	}
	if dec, _ := PullGateDecision(database, "a1"); !dec.Blocked {
		t.Fatalf("expected quarantined node blocked, got blocked=%v", dec.Blocked)
	}
	if gid, q, _, _ := membershipCacheState(database, "a1"); gid != nil || !q {
		t.Fatalf("expected cached quarantined (no group), got gid=%v q=%v", gid, q)
	}

	// Force the node into ring 1: the cache must clear quarantine immediately.
	if err := SetAgentGroup(database, "a1", 1, "admin override", "admin"); err != nil {
		t.Fatalf("SetAgentGroup: %v", err)
	}
	if gid, q, _, _ := membershipCacheState(database, "a1"); gid == nil || *gid != 1 || q {
		t.Fatalf("expected cached group 1 (not quarantined) after force, got gid=%v q=%v", gid, q)
	}
	if dec, _ := PullGateDecision(database, "a1"); dec.Blocked {
		t.Fatalf("expected forced node not blocked (quarantine cleared), got blocked=%v state=%s", dec.Blocked, dec.State)
	}

	// Unforce the tagless node: it must be re-quarantined immediately.
	if err := ClearAgentGroup(database, "a1"); err != nil {
		t.Fatalf("ClearAgentGroup: %v", err)
	}
	if gid, q, _, _ := membershipCacheState(database, "a1"); gid != nil || !q {
		t.Fatalf("expected cached quarantined after unforce (no group), got gid=%v q=%v", gid, q)
	}
	if dec, _ := PullGateDecision(database, "a1"); !dec.Blocked {
		t.Fatalf("expected re-quarantined node blocked after unforce, got blocked=%v", dec.Blocked)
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
	rolloutSeedAgent(t, database, "a1", "SRV-A", "cfg", "OLD", "Success")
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
