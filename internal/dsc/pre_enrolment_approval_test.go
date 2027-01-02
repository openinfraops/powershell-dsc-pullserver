package dsc_test

import (
	"database/sql"
	"net/http"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/dsc"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/service"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// A pre-enrolled node is compiled for its certificate when it registers. That MOF is the
// first one of a node that joins: the approval of its ring stays (#137).

func TestApprovalSurvivesTheFirstMofOfAPreEnrolledNode(t *testing.T) {
	checkApprovalAndFirstMof(t, testutil.SetupReregServerDB)
}

func TestMSSQL_ApprovalSurvivesTheFirstMofOfAPreEnrolledNode(t *testing.T) {
	checkApprovalAndFirstMof(t, testutil.SetupMSSQLReregServerDB)
}

func checkApprovalAndFirstMof(t *testing.T, setup func(*testing.T) *sql.DB) {
	t.Helper()
	for _, tc := range []struct {
		name           string
		otherNode      bool // the ring also has an approved node, that is behind
		compiledBefore bool
		passes         bool // the monitor runs while the node is compiled
	}{
		{"with another node", true, true, false},
		{"with another node, monitor during the compilation", true, true, true},
		{"never compiled, monitor during the compilation", true, false, true},
		{"alone in the ring", false, true, false},
		{"alone in the ring, monitor during the compilation", false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := setup(t)
			driver := config.Current.Database.Driver
			config.Current.DSCPullServer.EnableClientCertValidation = config.Ptr(true)
			if err := store.SaveConfigurationRepoSettings(db, driver, store.ConfigurationRepoSettings{URL: "https://git.example.test/r.git", Directory: "repo", CompilerScript: "c.ps1", SyncIntervalMins: 60}); err != nil {
				t.Fatal(err)
			}
			testutil.MustExec(t, db, `UPDATE dsc_settings SET group_deployment_enabled = 1 WHERE id = 1`)
			ring := approvedRing(t, db, driver, tc.otherNode, tc.compiledBefore)

			t.Cleanup(dsc.SetRepositoryCompiler(func(string) []service.CompiledConfiguration {
				if tc.passes {
					if _, err := store.RunRolloutMonitor(db, driver); err != nil {
						t.Errorf("monitor during the compilation: %v", err)
					}
				}
				return []service.CompiledConfiguration{{Name: "new01", Data: []byte("with credentials"), Commit: "c1"}}
			}))
			t.Cleanup(func() {
				service.WaitForCompiles(5 * time.Second)
				<-store.RequestRolloutRefresh(db, driver)
			})

			node := machine{t: t, db: db, cert: testutil.GenDSCClientCert(t)}
			if code := node.register("eeeeeeee-0000-0000-0000-000000000005", "NEW01"); code != http.StatusOK {
				t.Fatalf("registration: %d", code)
			}
			service.WaitForCompiles(5 * time.Second)
			wantRing(t, db, driver, ring, "after the registration", store.GateStateOpen)

			// Its next version needs an approval, as for the other nodes.
			if _, err := store.ImportCompiledConfigurations(db, []service.CompiledConfiguration{{Name: "new01", Data: []byte("next version"), Commit: "c2"}}); err != nil {
				t.Fatal(err)
			}
			wantRing(t, db, driver, ring, "after another version", store.GateStateManualWait)
		})
	}
}

// approvedRing creates a ring that an administrator approved, with the pre-enrolment of
// NEW01, and returns its id.
func approvedRing(t *testing.T, db *sql.DB, driver string, otherNode, compiled bool) int64 {
	t.Helper()
	testutil.MustExec(t, db, `INSERT INTO deployment_groups (name, position) VALUES ('prod', 1)`)
	var ring int64
	if err := db.QueryRow(`SELECT id FROM deployment_groups WHERE name = 'prod'`).Scan(&ring); err != nil {
		t.Fatal(err)
	}
	assign := func(agentID, name string, mof string) {
		t.Helper()
		if mof != "" {
			if _, err := store.ImportCompiledConfigurationsAndAssign(db, []service.CompiledConfiguration{{Name: name, Data: []byte(mof), Commit: "c1"}}, map[string]string{name: agentID}); err != nil {
				t.Fatal(err)
			}
		}
		testutil.MustExec(t, db, `INSERT INTO agent_group_assignments (agent_id, group_id) VALUES (?, ?)`, agentID, ring)
	}
	if otherNode {
		testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name, state, applied_config_checksum) VALUES ('other', 'OTHER', 'Success', 'OLD')`)
		assign("other", "other", "other v1")
	}
	testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name, state) VALUES ('TEMP-new', 'NEW01', 'waiting_for_registration')`)
	mof := ""
	if compiled {
		mof = "no credentials"
	}
	assign("TEMP-new", "new01", mof)
	if err := store.SaveRolloutPolicy(db, driver, store.RolloutPolicy{GroupID: ring, GateEnabled: true, PromotionMode: "manual", PromotionPercent: 100, FailureTolerancePct: 10}); err != nil {
		t.Fatalf("policy: %v", err)
	}
	if err := store.ApproveGroupGate(db, driver, ring, "admin", "go"); err != nil {
		t.Fatalf("approve: %v", err)
	}
	return ring
}

func wantRing(t *testing.T, db *sql.DB, driver string, ring int64, step, want string) {
	t.Helper()
	if _, err := store.RunRolloutMonitor(db, driver); err != nil {
		t.Fatalf("%s: monitor: %v", step, err)
	}
	gate, err := store.GetGroupGate(db, ring)
	if err != nil {
		t.Fatalf("%s: %v", step, err)
	}
	if gate.State != want {
		t.Errorf("%s: ring %s, want %s", step, gate.State, want)
	}
}
