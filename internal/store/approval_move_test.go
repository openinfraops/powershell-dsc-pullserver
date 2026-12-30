package store

import (
	"database/sql"
	"testing"
)

// An evaluation of the ring and the compilation of a node can run together. The evaluation
// must not put back the approval that it read before (#137).
func TestApprovalMovedDuringAnEvaluation(t *testing.T) {
	checkApprovalMovedDuringAnEvaluation(t, setupRolloutDB(t), "sqlite")
}

func TestMSSQL_ApprovalMovedDuringAnEvaluation(t *testing.T) {
	checkApprovalMovedDuringAnEvaluation(t, mssqlRolloutTestDB(t), "mssql")
}

func checkApprovalMovedDuringAnEvaluation(t *testing.T, db *sql.DB, driver string) {
	t.Helper()
	setRolloutMaster(t, db, true)
	gid := scenarioGroup(t, db, "prod", 1)
	seedConfig(t, db, "cfg", "v1")
	rolloutSeedAgent(t, db, "a1", "N1", "cfg", "OLD", "Success")
	assignAgent(t, db, "a1", gid)
	if err := SaveRolloutPolicy(db, driver, RolloutPolicy{GroupID: gid, GateEnabled: true, PromotionMode: "manual", PromotionPercent: 100, FailureTolerancePct: 10}); err != nil {
		t.Fatalf("policy: %v", err)
	}
	if err := ApproveGroupGate(db, driver, gid, "admin", "go"); err != nil {
		t.Fatalf("approve: %v", err)
	}
	// Another node joins: the evaluation has to store the new set of nodes.
	rolloutSeedAgent(t, db, "a2", "N2", "cfg", "", "Success")
	assignAgent(t, db, "a2", gid)
	seen, err := GetGroupGate(db, gid)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := evaluateGroupGate(db, gid, "prod")
	if err != nil || !dec.approval.changed {
		t.Fatalf("the evaluation has nothing to store: %+v, %v", dec, err)
	}

	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := MoveApprovedMemberTx(tx, "a1", RingMemberDigestTx(tx, "a1"), "a1", "MOVED"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	saved, err := saveGateEvaluation(db, driver, seen, dec, "v", currentConfigRevision(db))
	if err != nil {
		t.Fatal(err)
	}
	if saved {
		t.Error("the evaluation replaced an approval that moved")
	}
	if stored, err := storedApprovedMembers(db, gid); err != nil || stored != `{"a1":"MOVED"}` {
		t.Errorf("approved nodes = %s, %v", stored, err)
	}
}
