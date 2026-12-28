package store

import (
	"database/sql"
	"errors"
	"strings"
	"testing"
)

// upToDateLab is ringLab with a manual "prod" whose nodes already run the version.
func upToDateLab(t *testing.T) (*sql.DB, string) {
	t.Helper()
	db, _, v1 := ringLab(t, "manual")
	mustExecStore(t, db, `UPDATE agents SET applied_config_checksum = ? WHERE agent_id IN ('p1', 'p2')`, v1)
	return db, v1
}

func wantState(t *testing.T, db *sql.DB, ring int64, want string) GroupGate {
	t.Helper()
	g, err := GetGroupGate(db, ring)
	if err != nil || g.State != want {
		t.Fatalf("ring %d: state = %s (%s), want %s (%v)", ring, g.State, g.BlockingReason, want, err)
	}
	return g
}

func TestNothingToDeployNeedsNoApproval(t *testing.T) {
	db, v1 := upToDateLab(t)
	tick(t, db)
	if g := wantState(t, db, 2, GateStateOpen); g.ApprovedBy != approvedBySystem || g.ApprovedReason != reasonNothingToDeploy {
		t.Fatalf("the opening is not explained: %+v", g)
	}
	if err := UndoApprovalGroupGate(db, "sqlite", 2, "admin", "no"); !errors.Is(err, ErrGateNoActiveApproval) {
		t.Fatalf("undo: %v, want a refusal", err)
	}

	// The upstream ring stops being validated, then recovers: still nothing to deploy.
	mustExecStore(t, db, `UPDATE agents SET applied_config_checksum = 'OLD' WHERE agent_id = 'r1'`)
	tick(t, db)
	wantState(t, db, 2, GateStateClosed)
	mustExecStore(t, db, `UPDATE agents SET applied_config_checksum = ? WHERE agent_id = 'r1'`, v1)
	tick(t, db)
	wantState(t, db, 2, GateStateOpen)
	if n := countOf(t, db, `SELECT COUNT(*) FROM group_gate_events WHERE group_id = 2 AND action = 'approval_revoked'`); n != 0 {
		t.Errorf("%d revocations recorded for an approval that nobody gave", n)
	}

	// A new version, validated upstream, needs an approval.
	publish(t, db, "v2")
	mustExecStore(t, db, `UPDATE agents SET state = 'Success', has_error_last_report = 0, applied_config_checksum = (SELECT mof_sha256 FROM configuration_model WHERE name = 'cfg') WHERE agent_id IN ('r1', 'r2')`)
	tick(t, db)
	wantState(t, db, 2, GateStateManualWait)
	wantServed(t, db, "p1", false)
	if err := ApproveGroupGate(db, "sqlite", 2, "admin", "go"); err != nil {
		t.Fatal(err)
	}
	if g := wantState(t, db, 2, GateStateOpen); g.ApprovedBy != "admin" {
		t.Fatalf("approved by %q", g.ApprovedBy)
	}
}

// Whatever could still receive the version keeps the approval necessary.
func TestSomethingToDeployNeedsAnApproval(t *testing.T) {
	for name, query := range map[string]string{
		"a node is behind":                 `UPDATE agents SET applied_config_checksum = 'OLD' WHERE agent_id = 'p2'`,
		"a node in maintenance is behind":  `UPDATE agents SET applied_config_checksum = 'OLD', maintenance = 1 WHERE agent_id = 'p2'`,
		"a node fails":                     `UPDATE agents SET state = 'Failure', has_error_last_report = 1 WHERE agent_id = 'p2'`,
		"no node ever registered":          `UPDATE agents SET state = 'waiting_for_registration' WHERE agent_id IN ('p1', 'p2')`,
		"a node waits for its approval":    `UPDATE agents SET state = 'pending_reregistration' WHERE agent_id = 'p2'`,
		"a new node has not reported yet ": `UPDATE agents SET state = 'pending_apply', applied_config_checksum = NULL, registered_at = CURRENT_TIMESTAMP WHERE agent_id = 'p2'`,
	} {
		t.Run(name, func(t *testing.T) {
			db, _ := upToDateLab(t)
			mustExecStore(t, db, `UPDATE group_rollout_policy SET failure_tolerance_percent = 100 WHERE group_id = 2`)
			mustExecStore(t, db, query)
			tick(t, db)
			wantState(t, db, 2, GateStateManualWait)
		})
	}
	t.Run("a pre-enrolled node does not count", func(t *testing.T) {
		db, _ := upToDateLab(t)
		mustExecStore(t, db, `UPDATE agents SET state = 'waiting_for_registration', applied_config_checksum = NULL WHERE agent_id = 'p2'`)
		tick(t, db)
		wantState(t, db, 2, GateStateOpen)
	})
}

// A node that joins a ring opened this way is served; its next version is not.
func TestJoinARingWithNothingToDeploy(t *testing.T) {
	db, _ := upToDateLab(t)
	tick(t, db)
	seedConfig(t, db, "own", "own-v1")
	joinProd(t, db, "p3", "own")
	wantServed(t, db, "p3", true)
	seedConfig(t, db, "own", "own-v2")
	if _, err := BumpConfigRevision(db); err != nil {
		t.Fatal(err)
	}
	tick(t, db)
	wantServed(t, db, "p3", false)
}

// A failed read of the configuration of a late node must not make the server approve the
// ring by itself (#55), whatever the read that fails.
func TestReadErrorGivesNoAutomaticApproval(t *testing.T) {
	db, hook, v1 := ringLab(t, "manual")
	mustExecStore(t, db, `UPDATE agents SET applied_config_checksum = ? WHERE agent_id = 'p1'`, v1)
	mustExecStore(t, db, `UPDATE agents SET applied_config_checksum = 'OLD' WHERE agent_id = 'p2'`)
	tick(t, db)
	wantState(t, db, 2, GateStateManualWait)

	for _, read := range []string{"SELECT configuration_name FROM agent_configurations", "mof_sha256"} {
		for n, failed := 1, true; failed; n++ {
			seen := 0
			failed = false
			hook.set(func(q string) error {
				if strings.Contains(q, read) {
					if seen++; seen == n {
						failed = true
						return errors.New("injected: i/o timeout")
					}
				}
				return nil
			})
			_, _ = RunRolloutMonitor(db, "sqlite")
			hook.set(nil)
			if g, err := GetGroupGate(db, 2); err != nil || g.State == GateStateOpen {
				t.Fatalf("read %d of %q failed: ring %s, approved by %q (%v)", n, read, g.State, g.ApprovedBy, err)
			}
			wantServed(t, db, "p2", false)
		}
	}

	// The late node catches up: nothing is left to deploy.
	mustExecStore(t, db, `UPDATE agents SET applied_config_checksum = ? WHERE agent_id = 'p2'`, v1)
	tick(t, db)
	wantState(t, db, 2, GateStateOpen)
}

// An enrolled node without any configuration does not hold the ring.
func TestNodeWithoutConfigurationNeedsNoApproval(t *testing.T) {
	db, _ := upToDateLab(t)
	mustExecStore(t, db, `DELETE FROM agent_configurations WHERE agent_id = 'p2'`)
	mustExecStore(t, db, `UPDATE agents SET applied_config_checksum = NULL WHERE agent_id = 'p2'`)
	tick(t, db)
	if g := wantState(t, db, 2, GateStateOpen); g.ApprovedBy != approvedBySystem {
		t.Errorf("approved by %q", g.ApprovedBy)
	}
}
