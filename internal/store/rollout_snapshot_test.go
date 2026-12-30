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
	duringPass(t, 0, func() {
		rc3Exec(t, db, `UPDATE agent_configurations SET configuration_name = 'other' WHERE agent_id = 'a1'`)
		if _, err := BumpConfigRevision(db); err != nil {
			t.Fatal(err)
		}
	})
	if _, err := RunRolloutMonitor(db, driver); err != nil {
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

// duringPass runs change once, when the next snapshot still has left reads to do.
func duringPass(t *testing.T, left int, change func()) {
	t.Helper()
	done := false
	rolloutPassMu.Lock()
	defer rolloutPassMu.Unlock()
	afterFleetRead = func(n int) {
		if n == left && !done {
			done = true
			change()
		}
	}
	t.Cleanup(func() {
		rolloutPassMu.Lock() // no pass may still run
		defer rolloutPassMu.Unlock()
		afterFleetRead = func(int) {}
	})
}

const fleetReads = 6

func TestSnapshot_ForcedNodeWhateverTheMoment(t *testing.T) {
	checkForcedNodeWhateverTheMoment(t, setupRolloutDB, "sqlite")
}

func TestMSSQL_Snapshot_ForcedNodeWhateverTheMoment(t *testing.T) {
	checkForcedNodeWhateverTheMoment(t, mssqlRolloutTestDB, "mssql")
}

// An administrator forces a node in a closed ring, after any of the reads of the pass: the
// node stays there, and the open ring where it was, or where a rule sends it, does not
// release it.
func checkForcedNodeWhateverTheMoment(t *testing.T, setup func(*testing.T) *sql.DB, driver string) {
	for _, tc := range []struct {
		name   string
		before func(t *testing.T, db *sql.DB, closed, open int64)
	}{
		{"it was forced in the open ring", func(t *testing.T, db *sql.DB, closed, open int64) {
			assignAgent(t, db, "a1", open)
			rc3Exec(t, db, `UPDATE agents SET effective_group_id = NULL WHERE agent_id = 'a1'`)
		}},
		// The ring that the administrator chooses is the one of the last pass.
		{"a rule now sends it to the open ring", func(t *testing.T, db *sql.DB, closed, open int64) {
			rc3Exec(t, db, `UPDATE agents SET effective_group_id = ? WHERE agent_id = 'a1'`, closed)
			rc3Exec(t, db, `INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES ('a1', 'env', 'prod')`)
			rc3Exec(t, db, `INSERT INTO group_rules (group_id, match_on, tag_key, tag_value, name_pattern, priority, enabled) VALUES (?, 'tag', 'env', 'prod', '', 1, 1)`, open)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := setup(t)
			closed := snapshotManualRing(t, db, driver)
			open := scenarioGroup(t, db, "open", 2)
			if err := SaveRolloutPolicy(db, driver, RolloutPolicy{GroupID: open, GateEnabled: true, PromotionMode: "auto", PromotionPercent: 100, FailureTolerancePct: 100}); err != nil {
				t.Fatal(err)
			}
			seedConfig(t, db, "cfg", "v2")
			rolloutSeedAgent(t, db, "a1", "N1", "cfg", "OLD", "Success")
			for left := 0; left < fleetReads; left++ {
				rc3Exec(t, db, `DELETE FROM agent_group_assignments`)
				rc3Exec(t, db, `DELETE FROM agent_tags`)
				rc3Exec(t, db, `DELETE FROM group_rules`)
				tc.before(t, db, closed, open)
				duringPass(t, left, func() {
					if err := SetAgentGroup(db, "a1", closed, "hold", "admin"); err != nil {
						t.Fatal(err)
					}
				})
				if _, err := RunRolloutMonitor(db, driver); err != nil {
					t.Fatal(err)
				}
				var ring int64
				if err := db.QueryRow(`SELECT COALESCE(effective_group_id, 0) FROM agents WHERE agent_id = 'a1'`).Scan(&ring); err != nil {
					t.Fatal(err)
				}
				decision, err := PullGateDecisionRefreshed(db, "a1")
				if err != nil {
					t.Fatal(err)
				}
				if ring != closed || !decision.Blocked {
					t.Errorf("%d reads left: ring %d, want %d; blocked = %v by %q", left, ring, closed, decision.Blocked, decision.GroupName)
				}
			}
		})
	}
}

func TestSnapshot_QuarantineDuringThePass(t *testing.T) {
	checkQuarantineDuringThePass(t, setupRolloutDB, "sqlite")
}

func TestMSSQL_Snapshot_QuarantineDuringThePass(t *testing.T) {
	checkQuarantineDuringThePass(t, mssqlRolloutTestDB, "mssql")
}

// A node is put in quarantine after any of the reads of the pass: the pass does not take it
// out.
func checkQuarantineDuringThePass(t *testing.T, setup func(*testing.T) *sql.DB, driver string) {
	db := setup(t)
	ring := snapshotManualRing(t, db, driver)
	seedConfig(t, db, "cfg", "v2")
	rolloutSeedAgent(t, db, "a1", "N1", "cfg", "OLD", "Success")
	rc3Exec(t, db, `INSERT INTO group_rules (group_id, match_on, tag_key, tag_value, name_pattern, priority, enabled) VALUES (?, 'tag', 'env', 'prod', '', 1, 1)`, ring)
	for _, step := range []struct{ name, start, change string }{
		{"the quarantine is turned on", `UPDATE dsc_settings SET quarantine_enabled = 0`, `UPDATE dsc_settings SET quarantine_enabled = 1`},
		{"the last tag is removed", `INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES ('a1', 'env', 'prod')`, `DELETE FROM agent_tags`},
	} {
		for left := 0; left < fleetReads; left++ {
			rc3Exec(t, db, `DELETE FROM agent_tags`)
			rc3Exec(t, db, `UPDATE dsc_settings SET quarantine_enabled = 1`)
			rc3Exec(t, db, `UPDATE agents SET effective_group_id = NULL, quarantined = 0`)
			rc3Exec(t, db, step.start)
			duringPass(t, left, func() {
				rc3Exec(t, db, step.change)
				if err := RefreshAgentMembershipCache(db, "a1"); err != nil {
					t.Fatal(err)
				}
			})
			if _, err := RunRolloutMonitor(db, driver); err != nil {
				t.Fatal(err)
			}
			if decision, err := PullGateDecision(db, "a1"); err != nil || decision.GroupName != QuarantineGroupName {
				t.Errorf("%s, %d reads left: the node depends on %q (%v), want the quarantine", step.name, left, decision.GroupName, err)
			}
		}
	}
}

func TestSnapshot_TagChangedDuringThePass(t *testing.T) {
	checkTagChangedDuringThePass(t, setupRolloutDB(t), "sqlite")
}

func TestMSSQL_Snapshot_TagChangedDuringThePass(t *testing.T) {
	checkTagChangedDuringThePass(t, mssqlRolloutTestDB(t), "mssql")
}

// The tags of a node send it to another ring after any of the reads of the pass.
func checkTagChangedDuringThePass(t *testing.T, db *sql.DB, driver string) {
	t.Helper()
	test, prod := snapshotManualRing(t, db, driver), scenarioGroup(t, db, "other", 2)
	seedConfig(t, db, "cfg", "v2")
	rolloutSeedAgent(t, db, "a1", "N1", "cfg", "OLD", "Success")
	for value, ring := range map[string]int64{"test": test, "prod": prod} {
		rc3Exec(t, db, `INSERT INTO group_rules (group_id, match_on, tag_key, tag_value, name_pattern, priority, enabled) VALUES (?, 'tag', 'env', ?, '', 1, 1)`, ring, value)
	}
	rc3Exec(t, db, `INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES ('a1', 'env', 'test')`)
	for left := 0; left < fleetReads; left++ {
		rc3Exec(t, db, `UPDATE agent_tags SET tag_value = 'test'`)
		rc3Exec(t, db, `UPDATE agents SET effective_group_id = NULL, quarantined = 0`)
		duringPass(t, left, func() {
			rc3Exec(t, db, `UPDATE agent_tags SET tag_value = 'prod'`)
			if err := RefreshAgentMembershipCache(db, "a1"); err != nil {
				t.Fatal(err)
			}
		})
		if _, err := RunRolloutMonitor(db, driver); err != nil {
			t.Fatal(err)
		}
		var ring int64
		if err := db.QueryRow(`SELECT COALESCE(effective_group_id, 0) FROM agents WHERE agent_id = 'a1'`).Scan(&ring); err != nil || ring != prod {
			t.Errorf("%d reads left: ring %d (%v), want %d", left, ring, err, prod)
		}
	}
}
