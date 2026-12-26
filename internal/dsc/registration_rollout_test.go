package dsc_test

import (
	"net/http"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/testutil"
)

// A node that registers in an open upstream ring gets its configuration on its
// first request, and the ring that depends on it stays open, without any tick of
// the rollout monitor in between.
func TestRegistration_NewNodeIsServedAndKeepsRingsOpen(t *testing.T) {
	db, prod, newcomer := identityLab(t)
	const recID, newID, tempID = "cccccccc-0000-0000-0000-000000000003", "dddddddd-0000-0000-0000-000000000004", "TEMP-ws01"
	checksum := store.MofSHA256([]byte("mof dc01"))

	for i, name := range []string{"rec", "prod"} {
		testutil.MustExec(t, db, `INSERT INTO deployment_groups (id, name, position) VALUES (?, ?, ?)`, i+1, name, i+1)
		if err := store.SaveRolloutPolicy(db, "sqlite", store.RolloutPolicy{GroupID: int64(i + 1), GateEnabled: true, PromotionMode: "automatic", PromotionPercent: 100, FailureTolerancePct: 10}); err != nil {
			t.Fatalf("policy: %v", err)
		}
	}
	if err := store.AddGroupDependency(db, 2, 1); err != nil {
		t.Fatalf("dependency: %v", err)
	}
	// One validated node per ring, and a pre-enrolled entry in "rec".
	testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name, state) VALUES (?, 'REC01', 'Success')`, recID)
	testutil.MustExec(t, db, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, 'dc01')`, recID)
	testutil.MustExec(t, db, `UPDATE agents SET state = 'Success', applied_config_checksum = ? WHERE agent_id IN (?, ?)`, checksum, recID, victimID)
	testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name, state) VALUES (?, 'WS01', 'waiting_for_registration')`, tempID)
	for id, group := range map[string]int{recID: 1, tempID: 1, victimID: 2} {
		testutil.MustExec(t, db, `INSERT INTO agent_group_assignments (agent_id, group_id) VALUES (?, ?)`, id, group)
	}
	testutil.MustExec(t, db, `UPDATE dsc_settings SET group_deployment_enabled = 1 WHERE id = 1`)
	if _, err := store.RunRolloutMonitor(db, "sqlite"); err != nil {
		t.Fatalf("monitor: %v", err)
	}
	if code := prod.download(victimID, "DC01"); code != http.StatusOK {
		t.Fatalf("setup: prod should be open, got %d", code)
	}

	if code := newcomer.register(newID, "WS01"); code != http.StatusOK {
		t.Fatalf("register = %d", code)
	}
	// The evaluation in the background must be over before the configuration of the
	// test is restored.
	t.Cleanup(func() { <-store.RequestRolloutRefresh(db, config.Current.Database.Driver) })

	if code := newcomer.download(newID, "WS01"); code != http.StatusOK {
		t.Errorf("the new node was refused its configuration: %d", code)
	}
	if code := prod.download(victimID, "DC01"); code != http.StatusOK {
		t.Errorf("the registration closed the next ring: %d", code)
	}

	// The compilation of its MOF publishes a configuration: same expectation.
	if _, err := store.BumpConfigRevision(db); err != nil {
		t.Fatalf("bump: %v", err)
	}
	if code := newcomer.download(newID, "WS01"); code != http.StatusOK {
		t.Errorf("refused after a publication: %d", code)
	}
}
