package store

import (
	"database/sql"
	"testing"
)

// The monitor reads the fleet once per pass (rolloutTickCache). These tests run on both
// engines: the snapshot must give the decisions that a live read gives.

func TestSnapshot_KeepsAForceOfTheSamePass(t *testing.T) {
	checkSnapshotKeepsAForce(t, setupRolloutDB(t), "sqlite")
}

func TestMSSQL_Snapshot_KeepsAForceOfTheSamePass(t *testing.T) {
	checkSnapshotKeepsAForce(t, mssqlRolloutTestDB(t), "mssql")
}

// snapshotManualRing creates a manual ring that waits for an approval.
func snapshotManualRing(t *testing.T, db *sql.DB, driver string) int64 {
	t.Helper()
	setRolloutMaster(t, db, true)
	gid := scenarioGroup(t, db, "prod", 1)
	if err := SaveRolloutPolicy(db, driver, RolloutPolicy{GroupID: gid, GateEnabled: true, PromotionMode: "manual", PromotionPercent: 100, FailureTolerancePct: 10}); err != nil {
		t.Fatalf("policy: %v", err)
	}
	return gid
}

// monitorRing evaluates and stores a ring as a pass of the monitor does. during runs once
// the snapshot is taken and the version of the ring is read.
func monitorRing(t *testing.T, db *sql.DB, driver string, gid int64, during func()) GroupGate {
	t.Helper()
	cache, err := loadRolloutTickCache(db)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	revision := currentConfigRevision(db)
	version := currentGroupVersionWithCache(db, gid, cache)
	during()
	if _, err := ensureGroupGateRefreshedWithCache(db, driver, gid, "prod", version, revision, cache); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	gate, err := GetGroupGate(db, gid)
	if err != nil {
		t.Fatalf("read the gate: %v", err)
	}
	return gate
}

// A version published and forced during a pass is unknown to its snapshot: the pass must
// not take the force for an old one.
func checkSnapshotKeepsAForce(t *testing.T, db *sql.DB, driver string) {
	t.Helper()
	gid := snapshotManualRing(t, db, driver)
	seedConfig(t, db, "cfg", "v1")
	rolloutSeedAgent(t, db, "a1", "N1", "cfg", "OLD", "Success")
	assignAgent(t, db, "a1", gid)

	gate := monitorRing(t, db, driver, gid, func() {
		seedConfig(t, db, "cfg", "v2")
		if err := ForceGroupGateOpen(db, driver, gid, "admin", "urgent"); err != nil {
			t.Fatalf("force: %v", err)
		}
	})
	if gate.State != GateStateForcedOpen {
		t.Errorf("state = %s (%s), want %s: the pass ended the force", gate.State, gate.BlockingReason, GateStateForcedOpen)
	}

	// The force is only for its version: the next one ends it.
	seedConfig(t, db, "cfg", "v3")
	if gate := monitorRing(t, db, driver, gid, func() {}); gate.State != GateStateManualWait {
		t.Errorf("state after a newer version = %s, want %s", gate.State, GateStateManualWait)
	}
}

func TestSnapshot_KeepsAnApprovalOfTheSamePass(t *testing.T) {
	checkSnapshotKeepsAnApproval(t, setupRolloutDB(t), "sqlite")
}

func TestMSSQL_Snapshot_KeepsAnApprovalOfTheSamePass(t *testing.T) {
	checkSnapshotKeepsAnApproval(t, mssqlRolloutTestDB(t), "mssql")
}

// The same for a version published and approved during a pass, on a ring that already had
// an approval: the ring stays open, and the approval covers the nodes of the new version.
func checkSnapshotKeepsAnApproval(t *testing.T, db *sql.DB, driver string) {
	t.Helper()
	gid := snapshotManualRing(t, db, driver)
	seedConfig(t, db, "cfg", "v1")
	rolloutSeedAgent(t, db, "a1", "N1", "cfg", "OLD", "Success")
	assignAgent(t, db, "a1", gid)
	approve := func() {
		if err := ApproveGroupGate(db, driver, gid, "admin", "go"); err != nil {
			t.Fatalf("approve: %v", err)
		}
	}
	if gate := monitorRing(t, db, driver, gid, approve); gate.State != GateStateOpen {
		t.Fatalf("state after the approval = %s (%s), want %s", gate.State, gate.BlockingReason, GateStateOpen)
	}

	gate := monitorRing(t, db, driver, gid, func() {
		seedConfig(t, db, "cfg", "v2")
		approve()
	})
	if gate.State != GateStateOpen || gate.ApprovedVersion != currentGroupVersion(db, gid) {
		t.Errorf("state = %s (%s), approved version = %s; want an open ring, approved for its current version", gate.State, gate.BlockingReason, gate.ApprovedVersion)
	}

	// The approval is only for its version.
	seedConfig(t, db, "cfg", "v3")
	if gate := monitorRing(t, db, driver, gid, func() {}); gate.State != GateStateManualWait {
		t.Errorf("state after a newer version = %s, want %s", gate.State, GateStateManualWait)
	}
}

func TestSnapshot_SameVersionAsALiveRead(t *testing.T) {
	checkSnapshotVersion(t, setupRolloutDB(t), "sqlite")
}

func TestMSSQL_Snapshot_SameVersionAsALiveRead(t *testing.T) {
	checkSnapshotVersion(t, mssqlRolloutTestDB(t), "mssql")
}

// The API computes the version of a ring with a live read, the monitor with the snapshot.
// The first configuration of a node is the first one for the database: SQL Server ignores
// the case, SQLite does not.
func checkSnapshotVersion(t *testing.T, db *sql.DB, driver string) {
	t.Helper()
	gid := snapshotManualRing(t, db, driver)
	seedConfig(t, db, "Zeta", "z")
	seedConfig(t, db, "alpha", "a")
	rolloutSeedAgent(t, db, "a1", "N1", "Zeta", "", "Success")
	rc3Exec(t, db, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES ('a1', 'alpha')`)
	assignAgent(t, db, "a1", gid)
	rolloutSeedAgent(t, db, "a2", "Zeta", "", "", "Success") // no link: the name of the node
	assignAgent(t, db, "a2", gid)

	cache, err := loadRolloutTickCache(db)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if got, want := cache.configName("a1"), agentConfigName(db, "a1"); got != want {
		t.Errorf("first configuration: snapshot = %q, live = %q", got, want)
	}
	if got, want := currentGroupVersionWithCache(db, gid, cache), currentGroupVersion(db, gid); got != want {
		t.Errorf("ring version: snapshot = %s, live = %s", got, want)
	}
}

func TestSnapshot_ReadErrorIsNotKept(t *testing.T) {
	checkSnapshotReadError(t, setupRolloutDB(t), "sqlite")
}

func TestMSSQL_Snapshot_ReadErrorIsNotKept(t *testing.T) {
	checkSnapshotReadError(t, mssqlRolloutTestDB(t), "mssql")
}

// A checksum that could not be read once must not make its node look like a node without
// a configuration: the ring would have "nothing to deploy" and open by itself.
func checkSnapshotReadError(t *testing.T, db *sql.DB, driver string) {
	t.Helper()
	gid := snapshotManualRing(t, db, driver)
	rolloutSeedAgent(t, db, "a1", "N1", "cfg-ok", seedConfig(t, db, "cfg-ok", "v1"), "Success")
	assignAgent(t, db, "a1", gid)
	seedConfig(t, db, "cfg-late", "v2")
	rolloutSeedAgent(t, db, "a2", "N2", "cfg-late", "OLD", "Success")
	assignAgent(t, db, "a2", gid)

	cache, err := loadRolloutTickCache(db)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if _, err := cache.checksum("cfg-ok"); err != nil {
		t.Fatalf("checksum: %v", err)
	}
	closed, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	cache.db = closed // every read fails
	currentGroupVersionWithCache(db, gid, cache)
	cache.db = db // the database answers again

	if _, done, err := nothingToDeployWithCache(db, gid, cache); done || err != nil {
		t.Errorf("nothing to deploy = %v, %v; want false: a2 is behind", done, err)
	}
	if got, want := currentGroupVersionWithCache(db, gid, cache), currentGroupVersion(db, gid); got != want {
		t.Errorf("ring version after the error: snapshot = %s, live = %s", got, want)
	}
}

func TestSnapshot_DecisionOlderThanAChange(t *testing.T) {
	checkDecisionOlderThanAChange(t, setupRolloutDB(t), "sqlite")
}

func TestMSSQL_Snapshot_DecisionOlderThanAChange(t *testing.T) {
	checkDecisionOlderThanAChange(t, mssqlRolloutTestDB(t), "mssql")
}

// A node gets another configuration while a pass runs. The decision of the pass comes from
// the fleet as it was before: it must not carry the new revision, or the pull would trust it.
func checkDecisionOlderThanAChange(t *testing.T, db *sql.DB, driver string) {
	t.Helper()
	gid := snapshotManualRing(t, db, driver)
	seedConfig(t, db, "cfg", "v1")
	seedConfig(t, db, "other", "never approved")
	rolloutSeedAgent(t, db, "a1", "N1", "cfg", "OLD", "Success")
	assignAgent(t, db, "a1", gid)
	if err := ApproveGroupGate(db, driver, gid, "admin", "go"); err != nil {
		t.Fatal(err)
	}
	afterFleetSnapshot = func() {
		rc3Exec(t, db, `UPDATE agent_configurations SET configuration_name = 'other' WHERE agent_id = 'a1'`)
		if _, err := BumpConfigRevision(db); err != nil {
			t.Fatal(err)
		}
	}
	_, err := RunRolloutMonitor(db, driver)
	afterFleetSnapshot = func() {} // before the pull, which starts another pass
	if err != nil {
		t.Fatal(err)
	}
	decision, err := PullGateDecisionRefreshed(db, "a1")
	if err != nil {
		t.Fatal(err)
	}
	if !decision.Blocked {
		t.Errorf("the node can download a configuration that nobody approved: %+v", decision)
	}
}

func TestSnapshot_KeepsANodeForcedDuringThePass(t *testing.T) {
	checkSnapshotKeepsAForcedNode(t, setupRolloutDB(t))
}

func TestMSSQL_Snapshot_KeepsANodeForcedDuringThePass(t *testing.T) {
	checkSnapshotKeepsAForcedNode(t, mssqlRolloutTestDB(t))
}

// An administrator puts a node in another ring while a pass runs: the pass must not write
// back the ring of its snapshot.
func checkSnapshotKeepsAForcedNode(t *testing.T, db *sql.DB) {
	t.Helper()
	setRolloutMaster(t, db, true)
	before, after := scenarioGroup(t, db, "before", 1), scenarioGroup(t, db, "after", 2)
	rolloutSeedAgent(t, db, "a1", "N1", "cfg", "", "Success")
	assignAgent(t, db, "a1", before)
	rc3Exec(t, db, `UPDATE agents SET effective_group_id = NULL WHERE agent_id = 'a1'`) // the pass has a write to do
	cache, err := loadRolloutTickCache(db)
	if err != nil {
		t.Fatal(err)
	}
	rc3Exec(t, db, `UPDATE agent_group_assignments SET group_id = ? WHERE agent_id = 'a1'`, after)
	if err := setAgentEffectiveGroup(db, "a1", &after, false); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.refreshMembershipWrites(db); err != nil {
		t.Fatal(err)
	}
	var got int64
	if err := db.QueryRow(`SELECT COALESCE(effective_group_id, 0) FROM agents WHERE agent_id = 'a1'`).Scan(&got); err != nil || got != after {
		t.Errorf("ring of the node = %d (%v), want %d", got, err, after)
	}
}

func TestSnapshot_SameRingsAsALiveRead(t *testing.T) { checkSnapshotRings(t, setupRolloutDB(t)) }

func TestMSSQL_Snapshot_SameRingsAsALiveRead(t *testing.T) {
	checkSnapshotRings(t, mssqlRolloutTestDB(t))
}

// A node that matches two rules, a node of the trash, and a node whose last report failed:
// the snapshot gives the ring, the version and the decision that a live read gives.
func checkSnapshotRings(t *testing.T, db *sql.DB) {
	t.Helper()
	setRolloutMaster(t, db, true)
	first, second := scenarioGroup(t, db, "first", 1), scenarioGroup(t, db, "second", 2)
	for i, gid := range []int64{first, second} {
		rc3Exec(t, db, `INSERT INTO group_rules (group_id, match_on, tag_key, tag_value, name_pattern, priority, enabled) VALUES (?, 'tag', 'env', 'prod', '', ?, 1)`, gid, i)
	}
	applied := seedConfig(t, db, "cfg", "v1")
	for _, id := range []string{"good", "failed", "trashed"} {
		rolloutSeedAgent(t, db, id, "N-"+id, "cfg", applied, "Success")
		rc3Exec(t, db, `INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES (?, 'env', 'prod')`, id)
	}
	rc3Exec(t, db, `UPDATE agents SET has_error_last_report = 1 WHERE agent_id = 'failed'`)
	rc3Exec(t, db, `UPDATE agents SET deleted_at = ? WHERE agent_id = 'trashed'`, NowValue(currentDBDriver()))

	cache, err := loadRolloutTickCache(db)
	if err != nil {
		t.Fatal(err)
	}
	if got := cache.memberGroupID("good"); got != first {
		t.Errorf("ring of a node that matches two rules = %d, want the first rule (%d)", got, first)
	}
	for _, gid := range []int64{first, second} {
		if got, want := currentGroupVersionWithCache(db, gid, cache), currentGroupVersion(db, gid); got != want {
			t.Errorf("ring %d: version of the snapshot = %s, live = %s", gid, got, want)
		}
	}
	wantNothingToDeploy := func(step string, want bool) {
		t.Helper()
		cache, err := loadRolloutTickCache(db)
		if err != nil {
			t.Fatal(err)
		}
		_, live, err := nothingToDeploy(db, first)
		if err != nil {
			t.Fatal(err)
		}
		_, snapshot, err := nothingToDeployWithCache(db, first, cache)
		if err != nil || snapshot != want || live != want {
			t.Errorf("%s: nothing to deploy: snapshot = %v (%v), live = %v, want %v", step, snapshot, err, live, want)
		}
	}
	wantNothingToDeploy("a node whose last report failed", false)
	rc3Exec(t, db, `UPDATE agents SET has_error_last_report = 0 WHERE agent_id = 'failed'`)
	wantNothingToDeploy("every node is up to date", true)
}
