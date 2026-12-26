package store

import (
	"database/sql"
	"strings"
	"testing"
	"time"
)

// The FN2/F10 observation columns (satisfied_since / satisfied_version) are part
// of the 0002_v2_0_0 migration, so setupRolloutDB→Migrate already provides them.

func setGroupPolicy(t *testing.T, database *sql.DB, groupID int64, obs int) {
	t.Helper()
	err := SaveRolloutPolicy(database, "sqlite", RolloutPolicy{
		GroupID:             groupID,
		GateEnabled:         true,
		PromotionMode:       "automatic",
		PromotionPercent:    50,
		FailureTolerancePct: 10,
		ObservationMinutes:  obs,
	})
	if err != nil {
		t.Fatalf("set policy for group %d: %v", groupID, err)
	}
}

// TestEvaluateGroupGate_TransitiveDependencyChain verifies FN2/F3: in a chain
// dev→rec→val→prod, the last ring stays closed until the first ring is validated
// at promotion_percent, even when rec/val nodes are validated trivially.
func TestEvaluateGroupGate_TransitiveDependencyChain(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	for _, id := range []int64{1, 2, 3, 4} {
		seedGroup(t, database, id, map[int64]string{1: "dev", 2: "rec", 3: "val", 4: "prod"}[id])
		setGroupPolicy(t, database, id, 0)
	}
	ck := seedConfig(t, database, "cfg", "mof-content")
	// dev's node is NOT validated yet (appliedChecksum empty).
	rolloutSeedAgent(t, database, "a1", "NODE-DEV", "cfg", "", "Success")
	assignAgent(t, database, "a1", 1)
	// rec/val/prod nodes are validated trivially (nothing changed for them).
	rolloutSeedAgent(t, database, "b1", "NODE-REC", "cfg", ck, "Success")
	assignAgent(t, database, "b1", 2)
	rolloutSeedAgent(t, database, "c1", "NODE-VAL", "cfg", ck, "Success")
	assignAgent(t, database, "c1", 3)
	rolloutSeedAgent(t, database, "d1", "NODE-PROD", "cfg", ck, "Success")
	assignAgent(t, database, "d1", 4)
	// Chain: 2 depends on 1, 3 depends on 2, 4 depends on 3.
	for _, dep := range [][2]int64{{2, 1}, {3, 2}, {4, 3}} {
		if err := AddGroupDependency(database, dep[0], dep[1]); err != nil {
			t.Fatalf("dep %v: %v", dep, err)
		}
	}

	// dev not validated -> prod blocked (transitively through rec and val).
	dec, err := evaluateGroupGate(database, 4, "prod")
	if err != nil {
		t.Fatalf("evaluateGroupGate: %v", err)
	}
	if !dec.Blocked {
		t.Fatalf("expected prod blocked while dev is not validated, got open (%s)", dec.Reason)
	}
	if !containsSubstr(dec.Reason, "dev") {
		t.Fatalf("expected the reason to carry the root cause (dev), got %q", dec.Reason)
	}

	// Now dev validates -> the whole chain opens.
	if _, err := database.Exec(`UPDATE agents SET applied_config_checksum = ? WHERE agent_id = ?`, ck, "a1"); err != nil {
		t.Fatalf("validate dev: %v", err)
	}
	dec, err = evaluateGroupGate(database, 4, "prod")
	if err != nil {
		t.Fatalf("evaluateGroupGate: %v", err)
	}
	if dec.Blocked {
		t.Fatalf("expected prod open once dev is validated, got blocked (%s)", dec.Reason)
	}
}

// TestEvaluateGroupGate_DisabledUpstreamDoesNotBlock verifies FN2/F3: an upstream
// ring with gate_enabled=false evaluates open, so it does not block its dependents.
func TestEvaluateGroupGate_DisabledUpstreamDoesNotBlock(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	seedGroup(t, database, 2, "B")
	ck := seedConfig(t, database, "cfg", "mof-content")
	rolloutSeedAgent(t, database, "a1", "NODE-A", "cfg", ck, "Success")
	assignAgent(t, database, "a1", 1)
	rolloutSeedAgent(t, database, "b1", "NODE-B", "cfg", ck, "Success")
	assignAgent(t, database, "b1", 2)
	if err := AddGroupDependency(database, 2, 1); err != nil {
		t.Fatalf("dep: %v", err)
	}
	// A's gate is disabled -> open; B (with a policy) is not blocked by A.
	if err := SaveRolloutPolicy(database, "sqlite", RolloutPolicy{GroupID: 1, GateEnabled: false}); err != nil {
		t.Fatalf("policy A: %v", err)
	}
	setGroupPolicy(t, database, 2, 0)
	dec, err := evaluateGroupGate(database, 2, "B")
	if err != nil {
		t.Fatalf("evaluateGroupGate: %v", err)
	}
	if dec.Blocked {
		t.Fatalf("expected B open (A gate disabled), got blocked (%s)", dec.Reason)
	}
}

// TestEvaluateGroupGate_ManualWaitBlocksDependents verifies FN2/F3: an upstream
// ring in manual_wait blocks its dependents until approved.
func TestEvaluateGroupGate_ManualWaitBlocksDependents(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	seedGroup(t, database, 2, "B")
	ck := seedConfig(t, database, "cfg", "mof-content")
	rolloutSeedAgent(t, database, "a1", "NODE-A", "cfg", ck, "Success")
	assignAgent(t, database, "a1", 1)
	rolloutSeedAgent(t, database, "b1", "NODE-B", "cfg", ck, "Success")
	assignAgent(t, database, "b1", 2)
	if err := AddGroupDependency(database, 2, 1); err != nil {
		t.Fatalf("dep: %v", err)
	}
	// A is in manual promotion and one of its nodes is behind, in maintenance: every
	// counted node is validated, but its gate is manual_wait (blocked).
	rolloutSeedAgent(t, database, "a2", "NODE-A2", "cfg", "OLD", "Success")
	assignAgent(t, database, "a2", 1)
	mustExecStore(t, database, `UPDATE agents SET maintenance = 1 WHERE agent_id = 'a2'`)
	if err := SaveRolloutPolicy(database, "sqlite", RolloutPolicy{GroupID: 1, GateEnabled: true, PromotionMode: "manual", PromotionPercent: 50, FailureTolerancePct: 10}); err != nil {
		t.Fatalf("policy A: %v", err)
	}
	setGroupPolicy(t, database, 2, 0)
	dec, err := evaluateGroupGate(database, 2, "B")
	if err != nil {
		t.Fatalf("evaluateGroupGate: %v", err)
	}
	if !dec.Blocked || !strings.Contains(dec.Reason, "requires manual promotion approval") {
		t.Fatalf("expected B blocked by A manual_wait, got blocked=%v (%s)", dec.Blocked, dec.Reason)
	}
}

// TestRolloutObservation_WindowEnforced verifies FN2/F10: a ring with
// observation_minutes>0 stays closed until its dependencies have continuously
// satisfied the threshold for that long.
func TestRolloutObservation_WindowEnforced(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	seedGroup(t, database, 2, "B")
	ck := seedConfig(t, database, "cfg", "mof-content")
	rolloutSeedAgent(t, database, "a1", "NODE-A", "cfg", ck, "Success")
	assignAgent(t, database, "a1", 1)
	rolloutSeedAgent(t, database, "b1", "NODE-B", "cfg", ck, "Success")
	assignAgent(t, database, "b1", 2)
	if err := AddGroupDependency(database, 2, 1); err != nil {
		t.Fatalf("dep: %v", err)
	}
	setGroupPolicy(t, database, 1, 0)
	setGroupPolicy(t, database, 2, 30) // 30-minute soak

	// Minute 0: the clock just started -> closed.
	dec, err := evaluateGroupGate(database, 2, "B")
	if err != nil {
		t.Fatalf("evaluateGroupGate: %v", err)
	}
	if !dec.Blocked || dec.State != GateStateClosed {
		t.Fatalf("expected closed at minute 0, got blocked=%v state=%s (%s)", dec.Blocked, dec.State, dec.Reason)
	}

	// Backdate satisfied_since to 31 minutes ago and keep the recorded version.
	var version string
	if err := database.QueryRow(`SELECT COALESCE(satisfied_version, '') FROM group_gate WHERE group_id = 2`).Scan(&version); err != nil {
		t.Fatalf("read satisfied_version: %v", err)
	}
	backdated := time.Now().UTC().Add(-31 * time.Minute).Format("2006-01-02 15:04:05")
	if _, err := database.Exec(`UPDATE group_gate SET satisfied_since = ?, satisfied_version = ? WHERE group_id = 2`, backdated, version); err != nil {
		t.Fatalf("backdate: %v", err)
	}
	dec, err = evaluateGroupGate(database, 2, "B")
	if err != nil {
		t.Fatalf("evaluateGroupGate: %v", err)
	}
	if dec.Blocked {
		t.Fatalf("expected open after the soak elapsed, got blocked (%s)", dec.Reason)
	}
}

// TestRolloutObservation_ZeroBehavesAsToday verifies FN2/F10: observation_minutes=0
// opens the ring immediately, exactly as before.
func TestRolloutObservation_ZeroBehavesAsToday(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	seedGroup(t, database, 2, "B")
	ck := seedConfig(t, database, "cfg", "mof-content")
	rolloutSeedAgent(t, database, "a1", "NODE-A", "cfg", ck, "Success")
	assignAgent(t, database, "a1", 1)
	rolloutSeedAgent(t, database, "b1", "NODE-B", "cfg", ck, "Success")
	assignAgent(t, database, "b1", 2)
	if err := AddGroupDependency(database, 2, 1); err != nil {
		t.Fatalf("dep: %v", err)
	}
	setGroupPolicy(t, database, 1, 0)
	setGroupPolicy(t, database, 2, 0)
	dec, err := evaluateGroupGate(database, 2, "B")
	if err != nil {
		t.Fatalf("evaluateGroupGate: %v", err)
	}
	if dec.Blocked {
		t.Fatalf("expected open with observation_minutes=0, got blocked (%s)", dec.Reason)
	}
}

// TestRolloutObservation_ClockRestartsAfterDropAndRecover verifies FN2/F10: when
// an upstream ring drops below the threshold, clearObservation stops the clock so
// a flapping ring cannot accumulate soak time; a later recovery restarts it.
func TestRolloutObservation_ClockRestartsAfterDropAndRecover(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	seedGroup(t, database, 2, "B")
	ck := seedConfig(t, database, "cfg", "mof-content")
	rolloutSeedAgent(t, database, "a1", "NODE-A", "cfg", ck, "Success")
	assignAgent(t, database, "a1", 1)
	rolloutSeedAgent(t, database, "b1", "NODE-B", "cfg", ck, "Success")
	assignAgent(t, database, "b1", 2)
	if err := AddGroupDependency(database, 2, 1); err != nil {
		t.Fatalf("dep: %v", err)
	}
	setGroupPolicy(t, database, 1, 0)
	setGroupPolicy(t, database, 2, 30)

	// Minute 0: A is satisfied, so the clock starts and the ring is closed.
	dec, err := evaluateGroupGate(database, 2, "B")
	if err != nil {
		t.Fatalf("evaluateGroupGate: %v", err)
	}
	if !dec.Blocked {
		t.Fatalf("expected closed at minute 0, got open (%s)", dec.Reason)
	}

	// Minute 20: A drops below the threshold -> the clock must be cleared.
	if _, err := database.Exec(`UPDATE agents SET applied_config_checksum = '' WHERE agent_id = 'a1'`); err != nil {
		t.Fatalf("drop A: %v", err)
	}
	dec, err = evaluateGroupGate(database, 2, "B")
	if err != nil {
		t.Fatalf("evaluateGroupGate after drop: %v", err)
	}
	if !dec.Blocked {
		t.Fatalf("expected closed while A is below threshold, got open (%s)", dec.Reason)
	}
	var since sql.NullString
	if err := database.QueryRow(`SELECT satisfied_since FROM group_gate WHERE group_id = 2`).Scan(&since); err != nil {
		t.Fatalf("read satisfied_since after drop: %v", err)
	}
	if since.Valid {
		t.Fatalf("expected the observation clock to be cleared on a drop, got satisfied_since=%v", since.String)
	}

	// A recovers -> the clock restarts from now.
	if _, err := database.Exec(`UPDATE agents SET applied_config_checksum = ? WHERE agent_id = 'a1'`, ck); err != nil {
		t.Fatalf("recover A: %v", err)
	}
	dec, err = evaluateGroupGate(database, 2, "B")
	if err != nil {
		t.Fatalf("evaluateGroupGate after recover: %v", err)
	}
	if !dec.Blocked {
		t.Fatalf("expected closed after the clock restarted, got open (%s)", dec.Reason)
	}
	var version string
	if err := database.QueryRow(`SELECT COALESCE(satisfied_version, '') FROM group_gate WHERE group_id = 2`).Scan(&version); err != nil {
		t.Fatalf("read satisfied_version after recover: %v", err)
	}
	backdated := time.Now().UTC().Add(-31 * time.Minute).Format("2006-01-02 15:04:05")
	if _, err := database.Exec(`UPDATE group_gate SET satisfied_since = ?, satisfied_version = ? WHERE group_id = 2`, backdated, version); err != nil {
		t.Fatalf("backdate: %v", err)
	}
	dec, err = evaluateGroupGate(database, 2, "B")
	if err != nil {
		t.Fatalf("evaluateGroupGate after backdate: %v", err)
	}
	if dec.Blocked {
		t.Fatalf("expected open 30 minutes after the recovery, got blocked (%s)", dec.Reason)
	}
}

// TestRolloutObservation_ClockRestartsOnVersionChange verifies FN2/F10: the clock
// is scoped to the ring's current configuration snapshot, so publishing a new
// version restarts the soak even when the dependency is still satisfied.
func TestRolloutObservation_ClockRestartsOnVersionChange(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	seedGroup(t, database, 2, "B")
	ckA := seedConfig(t, database, "cfgA", "mof-a")
	ckB := seedConfig(t, database, "cfgB", "mof-b")
	rolloutSeedAgent(t, database, "a1", "NODE-A", "cfgA", ckA, "Success")
	assignAgent(t, database, "a1", 1)
	rolloutSeedAgent(t, database, "b1", "NODE-B", "cfgB", ckB, "Success")
	assignAgent(t, database, "b1", 2)
	if err := AddGroupDependency(database, 2, 1); err != nil {
		t.Fatalf("dep: %v", err)
	}
	setGroupPolicy(t, database, 1, 0)
	setGroupPolicy(t, database, 2, 30)

	// First evaluation starts the clock for version v1.
	dec, err := evaluateGroupGate(database, 2, "B")
	if err != nil {
		t.Fatalf("evaluateGroupGate: %v", err)
	}
	if !dec.Blocked {
		t.Fatalf("expected closed at minute 0, got open (%s)", dec.Reason)
	}
	var v1 string
	if err := database.QueryRow(`SELECT COALESCE(satisfied_version, '') FROM group_gate WHERE group_id = 2`).Scan(&v1); err != nil {
		t.Fatalf("read satisfied_version: %v", err)
	}
	if v1 == "" {
		t.Fatalf("expected a recorded satisfied_version, got empty")
	}

	// A new configuration for B (and B only) changes its snapshot, which must
	// restart the clock even though the dependency A is still satisfied.
	ckB2 := seedConfig(t, database, "cfgB", "mof-b-new")
	if ckB2 == ckB {
		t.Fatalf("test setup: expected a new checksum after re-seeding cfgB")
	}
	dec, err = evaluateGroupGate(database, 2, "B")
	if err != nil {
		t.Fatalf("evaluateGroupGate after version change: %v", err)
	}
	if !dec.Blocked {
		t.Fatalf("expected closed after the version change restarted the clock, got open (%s)", dec.Reason)
	}
	var v2 string
	if err := database.QueryRow(`SELECT COALESCE(satisfied_version, '') FROM group_gate WHERE group_id = 2`).Scan(&v2); err != nil {
		t.Fatalf("read satisfied_version after version change: %v", err)
	}
	if v2 == v1 {
		t.Fatalf("expected the recorded version to change after a config update, got v1=%s v2=%s", v1, v2)
	}

	// Backdate the new clock and verify the ring opens once it elapses.
	backdated := time.Now().UTC().Add(-31 * time.Minute).Format("2006-01-02 15:04:05")
	if _, err := database.Exec(`UPDATE group_gate SET satisfied_since = ?, satisfied_version = ? WHERE group_id = 2`, backdated, v2); err != nil {
		t.Fatalf("backdate: %v", err)
	}
	dec, err = evaluateGroupGate(database, 2, "B")
	if err != nil {
		t.Fatalf("evaluateGroupGate after backdate: %v", err)
	}
	if dec.Blocked {
		t.Fatalf("expected open after the new version's soak elapsed, got blocked (%s)", dec.Reason)
	}
}

// TestRolloutObservation_ForcedOpenIgnoresDelay verifies FN2/F10: a version-scoped
// forced open (an administrator expediting a canary) bypasses the soak time.
func TestRolloutObservation_ForcedOpenIgnoresDelay(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	seedGroup(t, database, 2, "B")
	ck := seedConfig(t, database, "cfg", "mof-content")
	rolloutSeedAgent(t, database, "a1", "NODE-A", "cfg", ck, "Success")
	assignAgent(t, database, "a1", 1)
	rolloutSeedAgent(t, database, "b1", "NODE-B", "cfg", ck, "Success")
	assignAgent(t, database, "b1", 2)
	if err := AddGroupDependency(database, 2, 1); err != nil {
		t.Fatalf("dep: %v", err)
	}
	setGroupPolicy(t, database, 1, 0)
	setGroupPolicy(t, database, 2, 30)

	// An administrator forces the ring open for the current version.
	if err := ForceGroupGateOpen(database, "sqlite", 2, "admin", "expedite the canary"); err != nil {
		t.Fatalf("ForceGroupGateOpen: %v", err)
	}
	dec, err := evaluateGroupGate(database, 2, "B")
	if err != nil {
		t.Fatalf("evaluateGroupGate: %v", err)
	}
	if dec.Blocked {
		t.Fatalf("expected a forced-open ring to ignore the observation delay, got blocked (%s)", dec.Reason)
	}
	if dec.State != GateStateForcedOpen {
		t.Fatalf("expected state %s, got %s", GateStateForcedOpen, dec.State)
	}
}

func containsSubstr(s, sub string) bool {
	return len(sub) > 0 && len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}
