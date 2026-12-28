package dsc_test

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/dsc"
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

	seedDependentRings(t, db)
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

// seedDependentRings creates the rings rec (1) and prod (2), where prod follows rec.
func seedDependentRings(t *testing.T, db *sql.DB) {
	t.Helper()
	for i, name := range []string{"rec", "prod"} {
		testutil.MustExec(t, db, `INSERT INTO deployment_groups (id, name, position) VALUES (?, ?, ?)`, i+1, name, i+1)
		if err := store.SaveRolloutPolicy(db, "sqlite", store.RolloutPolicy{GroupID: int64(i + 1), GateEnabled: true, PromotionMode: "automatic", PromotionPercent: 100, FailureTolerancePct: 10}); err != nil {
			t.Fatalf("policy: %v", err)
		}
	}
	if err := store.AddGroupDependency(db, 2, 1); err != nil {
		t.Fatalf("dependency: %v", err)
	}
}

// A node of prod downloads its configuration while an import of v2 is running (#54). It
// must not get v2, that rec has not received: the previous version or a refusal is fine.
func TestDownloadDuringAnImport(t *testing.T) {
	db, prod, _ := identityLab(t)
	const recID = "cccccccc-0000-0000-0000-000000000003"
	seedDependentRings(t, db)
	testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name, state) VALUES (?, 'REC01', 'Success')`, recID)
	testutil.MustExec(t, db, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, 'dc01')`, recID)
	testutil.MustExec(t, db, `UPDATE agents SET state = 'Success', applied_config_checksum = ? WHERE agent_id IN (?, ?)`, store.MofSHA256([]byte("mof dc01")), recID, victimID)
	testutil.MustExec(t, db, `INSERT INTO agent_group_assignments (agent_id, group_id) VALUES (?, 1), (?, 2)`, recID, victimID)
	testutil.MustExec(t, db, `UPDATE dsc_settings SET group_deployment_enabled = 1 WHERE id = 1`)
	if _, err := store.RunRolloutMonitor(db, "sqlite"); err != nil {
		t.Fatalf("monitor: %v", err)
	}
	if code := prod.download(victimID, "DC01"); code != http.StatusOK {
		t.Fatalf("setup: prod should be open, got %d", code)
	}
	t.Cleanup(func() { <-store.RequestRolloutRefresh(db, config.Current.Database.Driver) })
	testutil.MustExec(t, db, `UPDATE configuration_model SET last_usage = NULL`) // so that the download writes it

	tx, err := db.Begin() // holds the write lock, as a running import does
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- prod.do(http.MethodGet, victimID, "DC01", "", func(w http.ResponseWriter, r *http.Request) {
			dsc.ConfigurationContentHandler(store.NewNodeStore(db, "sqlite"), w, r)
		})
	}()
	time.Sleep(500 * time.Millisecond) // the download now waits for the lock
	for _, q := range []string{
		`UPDATE configuration_model SET mof_file = 'mof v2', mof_sha256 = '` + store.MofSHA256([]byte("mof v2")) + `' WHERE name = 'dc01'`,
		`UPDATE dsc_settings SET config_revision = config_revision + 1 WHERE id = 1`,
	} {
		if _, err := tx.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if rec := <-done; rec.Code == http.StatusOK && rec.Body.String() != "mof dc01" {
		t.Errorf("prod received %q before rec", rec.Body.String())
	}
	if code := prod.download(victimID, "DC01"); code != http.StatusForbidden {
		t.Errorf("after the import: %d, want 403", code)
	}
}
