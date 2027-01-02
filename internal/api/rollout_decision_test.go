package api

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// The rings page shows the decision that a node of the ring gets (#42).

func TestOverviewShowsTheDecisionOfTheNodes(t *testing.T) {
	checkOverviewDecision(t, testutil.SetupReregServerDB)
}

func TestMSSQL_OverviewShowsTheDecisionOfTheNodes(t *testing.T) {
	checkOverviewDecision(t, testutil.SetupMSSQLReregServerDB)
}

type shownDecision struct {
	Blocked, Outdated bool
	State, Reason     string
}

// overviewDecisions returns the decision of each ring, by name.
func overviewDecisions(t *testing.T, db *sql.DB) map[string]*shownDecision {
	t.Helper()
	w := httptest.NewRecorder()
	RolloutOverviewHandler(store.NewRolloutStore(db, config.Current.Database.Driver))(w, httptest.NewRequest(http.MethodGet, "/api/v1/rollout", nil))
	var answer struct {
		Groups []struct {
			Name     string
			Decision *shownDecision
		}
	}
	if err := json.Unmarshal(w.Body.Bytes(), &answer); err != nil || w.Code != http.StatusOK {
		t.Fatalf("%d %s (%v)", w.Code, w.Body, err)
	}
	decisions := map[string]*shownDecision{}
	for _, g := range answer.Groups {
		decisions[g.Name] = g.Decision
	}
	return decisions
}

func checkOverviewDecision(t *testing.T, setup func(*testing.T) *sql.DB) {
	// The ring "prod" has the node n1, and the node n2 is an orphan.
	for _, tc := range []struct {
		name, change string
		prod, orphan string // state shown
		reason       string // in the reason of prod
	}{
		{"open", ``, "open", "open", ""},
		{"closed", `UPDATE group_gate SET state = 'closed', blocking_reason = 'waits for rec'`, "closed", "closed", "waits for rec"},
		{"monitor stopped", `UPDATE group_gate SET updated_at = '2020-02-02 02:02:02'`, "error", "closed", "stale"},
		{"not evaluated yet", `DELETE FROM group_gate`, "error", "closed", "no persisted gate decision"},
		{"gate disabled while the ring is closed", `UPDATE group_gate SET state = 'closed', blocking_reason = 'waits for rec'; UPDATE group_rollout_policy SET gate_enabled = 0`, "open", "open", ""},
		{"frozen by an administrator", `UPDATE group_gate SET state = 'frozen', frozen_manually = 1, blocking_reason = 'frozen by hand'`, "frozen", "closed", "frozen by hand"},
		{"paused", `UPDATE dsc_settings SET group_deployment_paused = 1`, "paused", "paused", "paused"},
		{"forced during a pause", `UPDATE dsc_settings SET group_deployment_paused = 1; UPDATE group_gate SET state = 'forced_open'`, "forced_open", "paused", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := setup(t)
			driver := config.Current.Database.Driver
			ring, err := store.CreateGroup(db, "prod", "", 1)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.SaveRolloutPolicy(db, driver, store.RolloutPolicy{GroupID: ring, GateEnabled: true, PromotionMode: "automatic", PromotionPercent: 100, FailureTolerancePct: 10}); err != nil {
				t.Fatal(err)
			}
			testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name, state) VALUES ('n1', 'N1', 'Success'), ('n2', 'N2', 'Success')`)
			testutil.MustExec(t, db, `INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES ('n2', 'env', 'x')`)
			testutil.MustExec(t, db, `INSERT INTO agent_group_assignments (agent_id, group_id) VALUES ('n1', ?)`, ring)
			testutil.MustExec(t, db, `UPDATE dsc_settings SET group_deployment_enabled = 1 WHERE id = 1`)
			if _, err := store.RunRolloutMonitor(db, driver); err != nil {
				t.Fatal(err)
			}
			for _, change := range strings.Split(tc.change, ";") {
				if change != "" {
					testutil.MustExec(t, db, change)
				}
			}

			shown := overviewDecisions(t, db)
			for name, want := range map[string]struct{ node, state string }{"prod": {"n1", tc.prod}, "Orphaned": {"n2", tc.orphan}} {
				got := shown[name]
				if got == nil {
					t.Fatalf("%s: no decision", name)
				}
				if got.State != want.state {
					t.Errorf("%s: state %q, want %q", name, got.State, want.state)
				}
				node, err := store.PullGateDecision(db, want.node)
				if err != nil {
					t.Fatal(err)
				}
				if *got != (shownDecision{node.Blocked, node.Outdated, node.State, node.Reason}) {
					t.Errorf("%s: shown %+v, the node gets %+v", name, *got, node)
				}
			}
			if !strings.Contains(shown["prod"].Reason, tc.reason) || (tc.reason == "") != (shown["prod"].Reason == "") {
				t.Errorf("reason %q, want %q", shown["prod"].Reason, tc.reason)
			}

			// Without deployment by group, no gate is applied: nothing to show.
			testutil.MustExec(t, db, `UPDATE dsc_settings SET group_deployment_enabled = 0 WHERE id = 1`)
			for name, decision := range overviewDecisions(t, db) {
				if decision != nil {
					t.Errorf("switch off, %s: %+v, want none", name, *decision)
				}
			}
		})
	}
}
