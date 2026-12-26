package store

import (
	"database/sql"
	"strings"
	"sync"
	"testing"
	"time"
)

// seedNewNode adds a node as the registration does: no report yet.
func seedNewNode(t *testing.T, database *sql.DB, id string, groupID int64, age time.Duration) {
	t.Helper()
	rolloutSeedAgent(t, database, id, "NODE-"+id, "cfg", "", "pending_apply")
	if _, err := database.Exec(`UPDATE agents SET registered_at = ? WHERE agent_id = ?`, time.Now().UTC().Add(-age).Format("2006-01-02 15:04:05"), id); err != nil {
		t.Fatalf("registered_at: %v", err)
	}
	assignAgent(t, database, id, groupID)
}

// seedTwoRings creates "rec" (1), with one validated node, and "prod" (2), with
// one node, which depends on it at 100 %.
func seedTwoRings(t *testing.T) (*sql.DB, string) {
	t.Helper()
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "rec")
	seedGroup(t, database, 2, "prod")
	ck := seedConfig(t, database, "cfg", "mof-content")
	rolloutSeedAgent(t, database, "r1", "NODE-r1", "cfg", ck, "Success")
	assignAgent(t, database, "r1", 1)
	rolloutSeedAgent(t, database, "p1", "NODE-p1", "cfg", ck, "Success")
	assignAgent(t, database, "p1", 2)
	if err := AddGroupDependency(database, 2, 1); err != nil {
		t.Fatalf("dependency: %v", err)
	}
	for _, id := range []int64{1, 2} {
		saveTestPolicy(t, database, id, EmptyDependencyDefault)
	}
	return database, ck
}

func saveTestPolicy(t *testing.T, database *sql.DB, groupID int64, empty string) {
	t.Helper()
	if err := SaveRolloutPolicy(database, "sqlite", RolloutPolicy{GroupID: groupID, GateEnabled: true, PromotionMode: "automatic", PromotionPercent: 100, FailureTolerancePct: 10, EmptyDependency: empty}); err != nil {
		t.Fatalf("policy: %v", err)
	}
}

func mustExecStore(t *testing.T, database *sql.DB, query string, args ...interface{}) {
	t.Helper()
	if _, err := database.Exec(query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

// A node that registers in an upstream ring must not close the next ring before
// it had a chance to report. It counts from its first report, or after the grace.
func TestNewNodeDoesNotCloseTheNextRing(t *testing.T) {
	cases := []struct {
		name    string
		age     time.Duration
		change  string
		blocked bool
		reason  string
	}{
		{"just registered", time.Minute, "", false, ""},
		{"first report is a failure", time.Minute, `UPDATE agents SET state = 'Failure', has_error_last_report = 1 WHERE agent_id = 'new'`, true, "NODE-new"},
		{"failed, then served a new version", time.Minute, `UPDATE agents SET has_error_last_report = 1 WHERE agent_id = 'new'`, true, "NODE-new"},
		{"reported an older version", time.Minute, `UPDATE agents SET applied_config_checksum = 'OLD' WHERE agent_id = 'new'`, true, "NODE-new"},
		{"silent for more than a day", 25 * time.Hour, "", true, "NODE-new"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			database, _ := seedTwoRings(t)
			seedNewNode(t, database, "new", 1, c.age)
			if c.change != "" {
				mustExecStore(t, database, c.change)
			}
			dec, err := EvaluateGate(database, "p1")
			if err != nil {
				t.Fatalf("EvaluateGate: %v", err)
			}
			if dec.Blocked != c.blocked || !strings.Contains(dec.Reason, c.reason) {
				t.Fatalf("blocked=%v reason=%q, want blocked=%v with %q", dec.Blocked, dec.Reason, c.blocked, c.reason)
			}
		})
	}
}

// A ring made only of new nodes has validated nothing: it blocks the next ring,
// even when that ring lets an empty upstream ring through, and the orphans.
func TestRingOfNewNodesStillBlocks(t *testing.T) {
	database, _ := seedTwoRings(t)
	mustExecStore(t, database, `UPDATE agents SET deleted_at = CURRENT_TIMESTAMP WHERE agent_id = 'r1'`)
	seedNewNode(t, database, "new", 1, time.Minute)
	for _, empty := range []string{EmptyDependencyDefault, EmptyDependencyOpen} {
		saveTestPolicy(t, database, 2, empty)
		dec, err := EvaluateGate(database, "p1")
		if err != nil {
			t.Fatalf("EvaluateGate: %v", err)
		}
		if !dec.Blocked || !strings.Contains(dec.Reason, "1 awaiting first report") {
			t.Fatalf("empty_dependency=%s: blocked=%v reason=%q", empty, dec.Blocked, dec.Reason)
		}
	}
	if err := FreezeGroupGate(database, "sqlite", 1, "admin", "stop"); err != nil {
		t.Fatalf("freeze: %v", err)
	}
	if dec, _ := evaluateOrphanGate(database); !dec.Blocked {
		t.Fatal("the orphans must wait for a frozen ring of new nodes")
	}
}

// An action taken by an administrator between the read of the gate and the write
// of the evaluation must survive it (issue #9).
func TestGateEvaluationNeverOverwritesAnAdminAction(t *testing.T) {
	open := GateDecision{State: GateStateOpen}
	actions := map[string]struct {
		run   func(*sql.DB) error
		check func(GroupGate) bool
	}{
		"freeze": {
			func(db *sql.DB) error { return FreezeGroupGate(db, "sqlite", 1, "admin", "stop") },
			func(g GroupGate) bool { return g.FrozenManually && g.State == GateStateFrozen },
		},
		"force": {
			func(db *sql.DB) error { return ForceGroupGateOpen(db, "sqlite", 1, "admin", "urgent") },
			func(g GroupGate) bool { return g.ForcedVersion != "" && g.State == GateStateForcedOpen },
		},
	}
	for name, a := range actions {
		t.Run(name, func(t *testing.T) {
			database, _ := seedTwoRings(t)
			if _, err := RunRolloutMonitor(database, "sqlite"); err != nil {
				t.Fatalf("monitor: %v", err)
			}
			seen, err := GetGroupGate(database, 1)
			if err != nil {
				t.Fatalf("read gate: %v", err)
			}
			if err := a.run(database); err != nil {
				t.Fatalf("admin action: %v", err)
			}
			saved, err := saveGateEvaluation(database, "sqlite", seen, open, "v", 0)
			if err != nil || saved {
				t.Fatalf("saved=%v err=%v, want the outdated evaluation refused", saved, err)
			}
			if _, err := RunRolloutMonitor(database, "sqlite"); err != nil {
				t.Fatalf("monitor: %v", err)
			}
			if g, _ := GetGroupGate(database, 1); !a.check(g) {
				t.Fatalf("the admin action was lost: %+v", g)
			}
		})
	}
}

// Same guarantee with real passes running at the same time as the freezes.
func TestFreezeSurvivesConcurrentPasses(t *testing.T) {
	database, _ := seedTwoRings(t)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_, _ = RunRolloutMonitor(database, "sqlite")
			}
		}
	}()
	defer func() { close(stop); wg.Wait() }()
	for i := 0; i < 60; i++ {
		if err := FreezeGroupGate(database, "sqlite", 1, "admin", "stop"); err != nil {
			t.Fatalf("freeze: %v", err)
		}
		time.Sleep(3 * time.Millisecond)
		if g, err := GetGroupGate(database, 1); err != nil || !g.FrozenManually || g.State != GateStateFrozen {
			t.Fatalf("round %d: the freeze was lost: %+v (%v)", i, g, err)
		}
		if err := UnfreezeGroupGate(database, "sqlite", 1, "admin", "go"); err != nil {
			t.Fatalf("unfreeze: %v", err)
		}
	}
}

// A configuration change outdates every stored decision. The node request must get
// the decision of a new evaluation, without waiting for the monitor: open when the
// ring is open, blocked when it is not.
func TestPullEvaluatesAnOutdatedDecision(t *testing.T) {
	database, _ := seedTwoRings(t)
	if _, err := RunRolloutMonitor(database, "sqlite"); err != nil {
		t.Fatalf("monitor: %v", err)
	}
	if _, err := BumpConfigRevision(database); err != nil {
		t.Fatalf("bump: %v", err)
	}
	if dec, _ := PullGateDecision(database, "p1"); !dec.Blocked || !dec.Outdated {
		t.Fatalf("the stored decision should be outdated, got %+v", dec)
	}
	if dec, err := PullGateDecisionRefreshed(database, "p1"); err != nil || dec.Blocked {
		t.Fatalf("expected an open ring after the evaluation, got %+v (%v)", dec, err)
	}

	// A new version that "rec" has not validated must still hold "prod" back.
	seedConfig(t, database, "cfg", "mof-content-v2")
	if _, err := BumpConfigRevision(database); err != nil {
		t.Fatalf("bump: %v", err)
	}
	dec, err := PullGateDecisionRefreshed(database, "p1")
	if err != nil || !dec.Blocked || !strings.Contains(dec.Reason, `blocked by "rec"`) {
		t.Fatalf("expected prod held back by rec, got %+v (%v)", dec, err)
	}
}

// A new node is placed in its ring and the gates are evaluated right away.
func TestRefreshRolloutForNewNode(t *testing.T) {
	database, _ := seedTwoRings(t)
	seedNewNode(t, database, "new", 1, 0)
	mustExecStore(t, database, `UPDATE agents SET effective_group_id = NULL WHERE agent_id = 'new'`)
	if _, err := BumpConfigRevision(database); err != nil {
		t.Fatalf("bump: %v", err)
	}
	RefreshRolloutForNewNode(database, "sqlite", "new")
	<-RequestRolloutRefresh(database, "sqlite")
	for _, id := range []string{"new", "p1"} {
		if dec, err := PullGateDecision(database, id); err != nil || dec.Blocked {
			t.Fatalf("%s: expected an open ring, got %+v (%v)", id, dec, err)
		}
	}
}
