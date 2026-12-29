package store

import (
	"database/sql"
	"errors"
	"strings"
	"testing"
)

func rc3Exec(t *testing.T, db *sql.DB, q string, args ...interface{}) {
	t.Helper()
	if _, err := db.Exec(q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func rc3ManualRing(t *testing.T, db *sql.DB) string {
	t.Helper()
	setRolloutMaster(t, db, true)
	seedGroup(t, db, 1, "prod")
	ck := seedConfig(t, db, "cfg", "v1")
	rolloutSeedAgent(t, db, "a1", "N1", "cfg", "OLD", "Success")
	assignAgent(t, db, "a1", 1)
	rolloutSeedAgent(t, db, "TEMP-2", "N2", "cfg", "", "waiting_for_registration")
	assignAgent(t, db, "TEMP-2", 1)
	if err := SaveRolloutPolicy(db, "sqlite", RolloutPolicy{GroupID: 1, GateEnabled: true, PromotionMode: "manual", PromotionPercent: 100, FailureTolerancePct: 10}); err != nil {
		t.Fatalf("policy: %v", err)
	}
	return ck
}

// C2
func TestApprovalAndForceSurviveEnrolment(t *testing.T) {
	for _, mode := range []string{"approve", "force"} {
		t.Run(mode, func(t *testing.T) {
			db := setupRolloutDB(t)
			rc3ManualRing(t, db)
			var err error
			want := GateStateOpen
			if mode == "approve" {
				err = ApproveGroupGate(db, "sqlite", 1, "admin", "go")
			} else {
				err = ForceGroupGateOpen(db, "sqlite", 1, "admin", "go")
				want = GateStateForcedOpen
			}
			if err != nil {
				t.Fatal(err)
			}
			before := currentGroupVersion(db, 1)
			rc3Exec(t, db, `UPDATE agents SET state = 'pending_apply' WHERE agent_id = 'TEMP-2'`)
			if after := currentGroupVersion(db, 1); after != before {
				t.Fatalf("ring version changed on enrolment")
			}
			if dec, _ := evaluateGroupGate(db, 1, "prod"); dec.State != want {
				t.Fatalf("state after enrolment = %s (%s), want %s", dec.State, dec.Reason, want)
			}
		})
	}
}

// C3
func TestConfigApplyStateFollowsTargetChange(t *testing.T) {
	db := setupRolloutDB(t)
	ck := seedConfig(t, db, "cfg", "v1")
	seedConfig(t, db, "other", "v2")
	rolloutSeedAgent(t, db, "a1", "N1", "cfg", ck, "Success")
	refresh := func() {
		t.Helper()
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if err := RefreshConfigApplyStateTx(tx, "sqlite", "a1"); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	check := func(step, want string) {
		t.Helper()
		if got := readApplyState(t, db, "a1"); got != want {
			t.Fatalf("%s: %q, want %q", step, got, want)
		}
	}
	refresh()
	check("target applied", ConfigApplyStateApplied)
	rc3Exec(t, db, `UPDATE agent_configurations SET configuration_name = 'other'`)
	refresh()
	check("other configuration assigned", ConfigApplyStatePending)
	rc3Exec(t, db, `DELETE FROM agent_configurations`)
	refresh()
	check("configuration removed", ConfigApplyStateUnknown)

	rc3Exec(t, db, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES ('a1', 'cfg')`)
	refresh()
	var id int64
	if err := db.QueryRow(`SELECT id FROM configuration_model WHERE name = 'cfg'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	cm, err := GetConfigurationModel(db, id)
	if err != nil {
		t.Fatal(err)
	}
	cm.MofFile = []byte("v1 edited")
	if _, err := UpdateConfigurationModel(db, cm); err != nil {
		t.Fatal(err)
	}
	check("configuration edited", ConfigApplyStatePending)
	if err := DeleteConfigurationModel(db, id); !errors.Is(err, ErrConfigurationInUse) {
		t.Fatalf("delete a linked configuration: %v, want a refusal", err)
	}
	check("deletion refused", ConfigApplyStatePending)
}

// C4
func TestConfigApplyStateIgnoresCase(t *testing.T) {
	if got := configApplyState("abcd", "ABCD", true); got != ConfigApplyStateApplied {
		t.Fatalf("got %q", got)
	}
}

// C10
func TestApprovalRevokedWhenDependencyRegresses(t *testing.T) {
	db := setupRolloutDB(t)
	ck := rc3ManualRing(t, db)
	seedGroup(t, db, 2, "rec")
	rolloutSeedAgent(t, db, "u1", "U1", "cfg", ck, "Success")
	assignAgent(t, db, "u1", 2)
	if err := AddGroupDependency(db, 1, 2); err != nil {
		t.Fatal(err)
	}
	if err := ApproveGroupGate(db, "sqlite", 1, "admin", "go"); err != nil {
		t.Fatal(err)
	}
	rc3Exec(t, db, `UPDATE agents SET applied_config_checksum = 'OLD' WHERE agent_id = 'u1'`)
	tick := func() GateDecision {
		t.Helper()
		dec, err := ensureGroupGateRefreshed(db, "sqlite", 1, "prod", currentGroupVersion(db, 1), currentConfigRevision(db))
		if err != nil {
			t.Fatal(err)
		}
		return dec
	}
	if dec := tick(); dec.State != GateStateClosed {
		t.Fatalf("state = %s, want closed", dec.State)
	}
	events, _ := ListGroupGateEvents(db, 1, 1)
	if len(events) == 0 || events[0].Action != GateEventApprovalRevoked || !strings.Contains(events[0].Reason, "rec") {
		t.Fatalf("missing revocation event: %+v", events)
	}
	rc3Exec(t, db, `UPDATE agents SET applied_config_checksum = ? WHERE agent_id = 'u1'`, ck)
	if dec := tick(); dec.State != GateStateManualWait {
		t.Fatalf("state after recovery = %s, want manual_wait", dec.State)
	}
}

// C11
func TestUndoRefusedWhenNodeBoundByNameWasServed(t *testing.T) {
	db := setupRolloutDB(t)
	setRolloutMaster(t, db, true)
	seedGroup(t, db, 1, "prod")
	ck := seedConfig(t, db, "N1", "v1")
	rolloutSeedAgent(t, db, "a1", "N1", "", "OLD", "Success")
	assignAgent(t, db, "a1", 1)
	if err := SaveRolloutPolicy(db, "sqlite", RolloutPolicy{GroupID: 1, GateEnabled: true, PromotionMode: "manual", PromotionPercent: 100, FailureTolerancePct: 10}); err != nil {
		t.Fatal(err)
	}
	if err := ApproveGroupGate(db, "sqlite", 1, "admin", "go"); err != nil {
		t.Fatal(err)
	}
	if err := SetAgentServedConfig(db, "sqlite", "a1", "N1", ck); err != nil {
		t.Fatal(err)
	}
	if _, ok := UndoApprovalGroupGate(db, "sqlite", 1, "admin", "oops").(*ApprovalServedError); !ok {
		t.Fatalf("undo must be refused: the node was already served")
	}
}
