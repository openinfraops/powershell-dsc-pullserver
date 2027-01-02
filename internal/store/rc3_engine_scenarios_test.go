package store

import (
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/service"
)

// Scenarios shared by SQLite (below) and SQL Server (TestMSSQL_* in
// mssql_integration_test.go), so both engines prove the same behaviour.

func TestSQLite_DeploymentStatuses(t *testing.T) {
	checkDeploymentStatuses(t, setupRolloutDB(t), "sqlite")
}

func TestSQLite_ApprovalSurvivesEnrolment(t *testing.T) {
	checkApprovalSurvivesEnrolment(t, setupRolloutDB(t), "sqlite")
}

func TestSQLite_RefreshConfigApplyStateTx(t *testing.T) {
	checkRefreshConfigApplyStateTx(t, setupRolloutDB(t), "sqlite")
}

// scenarioGroup creates a ring and returns its generated id (the id column is an
// IDENTITY on SQL Server and cannot be chosen).
func scenarioGroup(t *testing.T, db *sql.DB, name string, position int) int64 {
	t.Helper()
	rc3Exec(t, db, `INSERT INTO deployment_groups (name, description, position) VALUES (?, '', ?)`, name, position)
	var id int64
	if err := db.QueryRow(`SELECT id FROM deployment_groups WHERE name = ?`, name).Scan(&id); err != nil {
		t.Fatalf("read group id: %v", err)
	}
	return id
}

func checkDeploymentStatuses(t *testing.T, db *sql.DB, driver string) {
	t.Helper()
	setRolloutMaster(t, db, true)
	rc3Exec(t, db, `UPDATE dsc_settings SET quarantine_enabled = 1 WHERE id = 1`)
	gid := scenarioGroup(t, db, "prod", 1)
	ck := seedConfig(t, db, "cfg", "v2")
	if err := BackfillMofSHA256(db); err != nil {
		t.Fatalf("backfill: %v", err)
	}

	rolloutSeedAgent(t, db, "ok", "N-OK", "cfg", "", "Success")
	if err := SetAgentServedConfig(db, driver, "ok", "cfg", ck); err != nil {
		t.Fatalf("served: %v", err)
	}
	if err := SetAgentAppliedConfig(db, driver, "ok", "cfg", ck); err != nil {
		t.Fatalf("applied: %v", err)
	}
	rc3Exec(t, db, `INSERT INTO reports (agent_id, job_id, status, mof_applied) VALUES ('ok', 'job-1', 'Success', 1)`)

	rolloutSeedAgent(t, db, "held", "N-HELD", "cfg", "OLD", "Success")
	assignAgent(t, db, "held", gid)
	if err := setGroupGateState(db, driver, GroupGate{GroupID: gid, State: GateStateClosed, BlockingReason: "blocked by rec"}); err != nil {
		t.Fatalf("gate: %v", err)
	}

	rolloutSeedAgent(t, db, "maint", "N-MAINT", "cfg", ck, "Success")
	rc3Exec(t, db, `UPDATE agents SET maintenance = 1 WHERE agent_id = 'maint'`)
	rolloutSeedAgent(t, db, "quar", "N-QUAR", "cfg", ck, "Success")
	rc3Exec(t, db, `UPDATE agents SET quarantined = 1 WHERE agent_id = 'quar'`)

	got, err := DeploymentStatuses(db, time.Now().UTC(), DefaultSilentAfter)
	if err != nil {
		t.Fatalf("DeploymentStatuses: %v", err)
	}
	checkStatusOfEachNode(t, db, got)
	if len(got) != 4 {
		t.Fatalf("got %d nodes, want 4: %+v", len(got), got)
	}
	date := regexp.MustCompile(`^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})?$`)
	for id, want := range map[string][2]string{
		"ok":    {DeployUpToDate, ""},
		"held":  {DeployPending, "Gate closed: blocked by rec"},
		"maint": {DeployMaintenance, ""},
		"quar":  {DeployQuarantined, ""},
	} {
		d := got[id]
		if d.Status != want[0] || d.Reason != want[1] {
			t.Errorf("%s = %q (%q), want %q (%q)", id, d.Status, d.Reason, want[0], want[1])
		}
		for name, v := range map[string]string{"served_at": d.ServedAt, "applied_at": d.AppliedAt, "last_report_at": d.LastReportAt} {
			if !date.MatchString(v) {
				t.Errorf("%s %s = %q, want empty or YYYY-MM-DD HH:MM:SS", id, name, v)
			}
		}
	}
	d := got["ok"]
	if d.ServedAt == "" || d.AppliedAt == "" || d.LastReportAt == "" || d.LastReportStatus != "Success" || !strings.EqualFold(d.TargetChecksum, ck) {
		t.Errorf("incomplete information for an up to date node: %+v", d)
	}
}

func checkApprovalSurvivesEnrolment(t *testing.T, db *sql.DB, driver string) {
	t.Helper()
	setRolloutMaster(t, db, true)
	gid := scenarioGroup(t, db, "prod", 1)
	seedConfig(t, db, "cfg", "v1")
	rolloutSeedAgent(t, db, "a1", "N1", "cfg", "OLD", "Success")
	assignAgent(t, db, "a1", gid)
	rolloutSeedAgent(t, db, "TEMP-2", "N2", "cfg", "", "waiting_for_registration")
	assignAgent(t, db, "TEMP-2", gid)
	if err := SaveRolloutPolicy(db, driver, RolloutPolicy{GroupID: gid, GateEnabled: true, PromotionMode: "manual", PromotionPercent: 100, FailureTolerancePct: 10}); err != nil {
		t.Fatalf("policy: %v", err)
	}
	if err := ApproveGroupGate(db, driver, gid, "admin", "go"); err != nil {
		t.Fatalf("approve: %v", err)
	}
	before := currentGroupVersion(db, gid)
	rc3Exec(t, db, `UPDATE agents SET state = 'pending_apply' WHERE agent_id = 'TEMP-2'`)
	if after := currentGroupVersion(db, gid); after != before {
		t.Fatalf("ring version changed on enrolment")
	}
	dec, err := ensureGroupGateRefreshed(db, driver, gid, "prod", currentGroupVersion(db, gid), currentConfigRevision(db))
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if dec.State != GateStateOpen {
		t.Fatalf("state after enrolment = %s (%s), want %s", dec.State, dec.Reason, GateStateOpen)
	}
}

func checkRefreshConfigApplyStateTx(t *testing.T, db *sql.DB, driver string) {
	t.Helper()
	ck := seedConfig(t, db, "cfg", "v1")
	seedConfig(t, db, "other", "v2")
	rolloutSeedAgent(t, db, "a1", "N1", "cfg", ck, "Success")
	for _, step := range []struct{ config, want string }{
		{"cfg", ConfigApplyStateApplied},
		{"other", ConfigApplyStatePending},
	} {
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(`UPDATE agent_configurations SET configuration_name = ? WHERE agent_id = 'a1'`, step.config); err != nil {
			t.Fatalf("assign %s: %v", step.config, err)
		}
		if err := RefreshConfigApplyStateTx(tx, driver, "a1"); err != nil {
			t.Fatalf("refresh %s: %v", step.config, err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if got := readApplyState(t, db, "a1"); got != step.want {
			t.Fatalf("%s: %q, want %q", step.config, got, step.want)
		}
	}
}

func TestSQLite_MaintenanceVersion(t *testing.T) {
	checkMaintenanceVersion(t, setupRolloutDB(t), "sqlite")
}

// checkMaintenanceVersion checks that a node in maintenance keeps the version that it
// runs (#41).
func checkMaintenanceVersion(t *testing.T, db *sql.DB, driver string) {
	t.Helper()
	for _, mof := range []string{"v1", "v2"} {
		if _, err := ImportCompiledConfigurations(db, []service.CompiledConfiguration{{Name: "cfg", Data: []byte(mof)}}); err != nil {
			t.Fatal(err)
		}
	}
	rolloutSeedAgent(t, db, "n", "N", "cfg", "", "Success")
	s := NewNodeStore(db, driver)
	for _, tc := range []struct {
		maintenance bool
		applied     string
		want        MaintenanceVersion
	}{
		{false, "v1", MaintenanceVersion{}},
		{true, "v1", MaintenanceVersion{InMaintenance: true, Mof: []byte("v1")}},
		{true, "v2", MaintenanceVersion{InMaintenance: true, Mof: []byte("v2"), Current: true}},
		{true, "v3", MaintenanceVersion{InMaintenance: true}},
	} {
		rc3Exec(t, db, `UPDATE agents SET maintenance = ?, applied_config_checksum = ? WHERE agent_id = 'n'`, tc.maintenance, MofSHA256([]byte(tc.applied)))
		got, err := s.MaintenanceVersion("n", "CFG")
		if err != nil {
			t.Fatal(err)
		}
		if got.InMaintenance != tc.want.InMaintenance || got.Current != tc.want.Current || string(got.Mof) != string(tc.want.Mof) {
			t.Errorf("maintenance=%v, applied=%s: %+v (%s)", tc.maintenance, tc.applied, got, got.Mof)
		}
	}
}

func TestSQLite_ReleasedMof(t *testing.T) { checkReleasedMof(t, setupRolloutDB(t), "sqlite") }

// checkReleasedMof publishes a version while the decision for the previous one is taken
// (#54): only the version that was decided on can be served.
func checkReleasedMof(t *testing.T, db *sql.DB, driver string) {
	t.Helper()
	s := NewNodeStore(db, driver)
	publish := func(mof string) {
		t.Helper()
		if _, err := ImportCompiledConfigurations(db, []service.CompiledConfiguration{{Name: "cfg", Data: []byte(mof)}}); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(step, want string, wantOK bool, wantErr error, released func() bool) {
		t.Helper()
		mof, ok, err := s.ReleasedMof("CFG", released)
		if ok != wantOK || !errors.Is(err, wantErr) || (ok && string(mof) != want) {
			t.Errorf("%s: %q, %v, %v, want %q, %v, %v", step, mof, ok, err, want, wantOK, wantErr)
		}
	}
	expect("no configuration", "", false, sql.ErrNoRows, func() bool { return true })
	publish("v1")
	expect("released", "v1", true, nil, func() bool { return true })
	expect("refused", "", false, nil, func() bool { return false })

	calls := 0
	expect("the new version is refused", "", false, nil, func() bool {
		calls++
		if calls == 1 {
			publish("v2")
		}
		return calls == 1
	})
	calls = 0
	expect("the new version is released", "v3", true, nil, func() bool {
		calls++
		if calls == 1 { // through the API, which keeps the id of the row
			var id int64
			if err := db.QueryRow(`SELECT id FROM configuration_model WHERE name = 'cfg'`).Scan(&id); err != nil {
				t.Fatal(err)
			}
			if _, err := UpdateConfigurationModel(db, &schema.ConfigurationModel{ID: id, UploadedBy: "admin", MofFile: []byte("v3")}); err != nil {
				t.Fatal(err)
			}
		}
		return true
	})
	calls = 0
	expect("published at each attempt", "", false, ErrConfigurationChanging, func() bool {
		calls++
		publish(fmt.Sprintf("v3.%d", calls))
		return true
	})
}

func TestSQLite_UsedVersionIsNeverDeleted(t *testing.T) {
	checkUsedVersionIsNeverDeleted(t, setupRolloutDB(t), "sqlite")
}

// checkUsedVersionIsNeverDeleted checks the deletion and the cleanup of the versions that
// nodes use: by a link, by the name of the node, or because the node runs an old one.
func checkUsedVersionIsNeverDeleted(t *testing.T, db *sql.DB, driver string) {
	t.Helper()
	insert := func(name, base, mof string) int64 {
		t.Helper()
		rc3Exec(t, db, `INSERT INTO configuration_model (name, original_name, uploaded_by, mof_file, mof_sha256) VALUES (?, ?, 'test', ?, ?)`,
			name, base, []byte(mof), MofSHA256([]byte(mof)))
		var id int64
		if err := db.QueryRow(`SELECT id FROM configuration_model WHERE name = ?`, name).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	const old = "-2026010%d_000000.000"
	used := map[string]int64{
		"linked, renamed by 2.0.0": insert("web2", "web", "w"),
		"name of the node":         insert("srv01", "srv", "s"),
		"run by a late node":       insert("app"+fmt.Sprintf(old, 1), "app", "a1"),
		"latest copy of a MOF":     insert("app"+fmt.Sprintf(old, 3), "app", "a2"),
	}
	unused := map[string]int64{
		"older copy of a MOF":  0,
		"old, nobody runs it":  insert("app"+fmt.Sprintf(old, 4), "app", "a4"),
		"run by a trashed one": insert("app"+fmt.Sprintf(old, 5), "app", "a5"),
	}
	current := insert("app", "app", "a6")
	// The older copy must have the smaller id: insert it, then its latest copy again.
	unused["older copy of a MOF"] = used["latest copy of a MOF"]
	used["latest copy of a MOF"] = insert("app"+fmt.Sprintf(old, 6), "app", "a2")

	rolloutSeedAgent(t, db, "n1", "N1", "WEB2", "", "Success")
	rolloutSeedAgent(t, db, "n2", "SRV01", "", "", "Success")
	rolloutSeedAgent(t, db, "n3", "N3", "app", MofSHA256([]byte("a1")), "Success")
	rolloutSeedAgent(t, db, "n4", "N4", "app", MofSHA256([]byte("a2")), "Success")
	rolloutSeedAgent(t, db, "n5", "N5", "", MofSHA256([]byte("a5")), "Success")
	rc3Exec(t, db, `UPDATE agents SET deleted_at = ? WHERE agent_id = 'n5'`, NowValue(driver))

	for name, id := range used {
		if err := DeleteConfigurationModel(db, id); !errors.Is(err, ErrConfigurationInUse) {
			t.Errorf("%s: %v, want a refusal", name, err)
		}
	}
	n, err := PruneOldConfigurationVersions(db, 1)
	if err != nil || n != int64(len(unused)) {
		t.Errorf("cleanup: %d deleted (%v), want %d", n, err, len(unused))
	}
	exists := func(id int64) bool {
		return countOf(t, db, fmt.Sprintf(`SELECT COUNT(*) FROM configuration_model WHERE id = %d`, id)) == 1
	}
	used["current version"] = current
	for name, id := range used {
		if !exists(id) {
			t.Errorf("%s: deleted by the cleanup", name)
		}
	}
	for name, id := range unused {
		if exists(id) {
			t.Errorf("%s: still there after the cleanup", name)
		}
	}
	// Once the node runs the current version, the old one can go.
	rc3Exec(t, db, `UPDATE agents SET applied_config_checksum = ? WHERE agent_id = 'n3'`, MofSHA256([]byte("a6")))
	if err := DeleteConfigurationModel(db, used["run by a late node"]); err != nil {
		t.Errorf("delete a version that nobody runs any more: %v", err)
	}
}
