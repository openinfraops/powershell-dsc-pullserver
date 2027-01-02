package store

import (
	"database/sql"
	"errors"
	"fmt"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
)

func execAll(t *testing.T, db *sql.DB, stmts ...string) {
	t.Helper()
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}
}

func countOf(t *testing.T, db *sql.DB, query string, args ...interface{}) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatalf("query %q: %v", query, err)
	}
	return n
}

// TestUpgrade_UpperCaseAgentIDWithChildren upgrades a v1.16 database whose agent
// ids are in upper case, as an LCM sends them. Every row that refers to the node
// must follow, and `migrate --check` must neither object nor change anything.
func TestUpgrade_UpperCaseAgentIDWithChildren(t *testing.T) {
	const upper, canon = "34C8104D-F7BA-4672-8226-0809B0A3BEC3", "34c8104d-f7ba-4672-8226-0809b0a3bec3"
	db := openTestSQLite(t)
	applyLegacySchema(t, db)
	execAll(t, db,
		`INSERT INTO agents (agent_id, node_name) VALUES ('`+upper+`', 'WS01')`,
		`INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES ('`+upper+`', 'env', 'prod')`,
		`INSERT INTO agent_configurations (agent_id, configuration_name) VALUES ('`+upper+`', 'ws01')`,
		`INSERT INTO agent_ips (agent_id, ip_address) VALUES ('`+upper+`', '10.0.0.1')`,
		`INSERT INTO properties (id, name) VALUES (1, 'Site')`,
		`INSERT INTO node_properties (node_id, property_id, value) VALUES ('`+upper+`', 1, 'Paris')`,
		`INSERT INTO error_occurrences (fingerprint, node_id) VALUES ('fp', '`+upper+`')`,
	)
	report, err := CheckMigrationReadiness(db, &config.DBConfig{Driver: "sqlite", Database: "test.db"})
	if err != nil {
		t.Fatal(err)
	}
	if report.HasBlockers {
		t.Fatalf("unexpected blocker: %s", report)
	}
	if n := countOf(t, db, `SELECT COUNT(*) FROM agents WHERE agent_id = ?`, upper); n != 1 {
		t.Fatal("migrate --check must leave the database unchanged")
	}

	if err := Migrate(db, "sqlite"); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	for _, c := range []agentIDCarrier{{"agents", "agent_id"}, {"agent_tags", "agent_id"}, {"agent_configurations", "agent_id"}, {"agent_ips", "agent_id"}, {"node_properties", "node_id"}, {"error_occurrences", "node_id"}} {
		if n := countOf(t, db, `SELECT COUNT(*) FROM `+c.table+` WHERE `+c.column+` = ?`, canon); n != 1 {
			t.Errorf("%s: %d row(s) under the canonical id, want 1", c.table, n)
		}
	}
}

// TestMigrationCheck_ReportsFailingRewrite verifies that `migrate --check` detects
// a rewrite that cannot succeed.
func TestMigrationCheck_ReportsFailingRewrite(t *testing.T) {
	db := openTestSQLite(t)
	applyLegacySchema(t, db)
	execAll(t, db,
		`INSERT INTO agents (agent_id, node_name) VALUES ('AGENT-A', 'node-a')`,
		`CREATE TRIGGER refuse BEFORE UPDATE ON agents BEGIN SELECT RAISE(ABORT, 'refused'); END`)
	report, err := CheckMigrationReadiness(db, &config.DBConfig{Driver: "sqlite", Database: "test.db"})
	if err != nil {
		t.Fatal(err)
	}
	if !report.HasBlockers || report.RewriteError == "" {
		t.Fatalf("expected a blocker, got: %s", report)
	}
}

// twoRings builds dev <- prod, one enrolled node each, with configuration "cfg"
// at version v1, and runs one monitor pass.
func twoRings(t *testing.T) (db *sql.DB, v1 string) {
	t.Helper()
	db = openMigratedSQLite(t)
	setRolloutMaster(t, db, true)
	seedGroup(t, db, 1, "dev")
	seedGroup(t, db, 2, "prod")
	v1 = seedConfig(t, db, "cfg", "v1")
	rolloutSeedAgent(t, db, "d1", "DEV1", "cfg", "", "pending_apply")
	rolloutSeedAgent(t, db, "p1", "PROD1", "cfg", "", "pending_apply")
	assignAgent(t, db, "d1", 1)
	assignAgent(t, db, "p1", 2)
	if err := AddGroupDependency(db, 2, 1); err != nil {
		t.Fatal(err)
	}
	monitorPass(t, db)
	return db, v1
}

func monitorPass(t *testing.T, db *sql.DB) {
	t.Helper()
	if _, err := RunRolloutMonitor(db, "sqlite"); err != nil {
		t.Fatal(err)
	}
}

func pullBlocked(t *testing.T, db *sql.DB, agentID string) bool {
	t.Helper()
	d, err := PullGateDecision(db, agentID)
	if err != nil {
		t.Fatal(err)
	}
	return d.Blocked
}

// reportConfig records what SendReport stores for a node.
func reportConfig(t *testing.T, db *sql.DB, agentID, checksum, state string) {
	t.Helper()
	execAll(t, db, fmt.Sprintf(`UPDATE agents SET served_config_checksum = '%[1]s', applied_config_checksum = '%[1]s', state = '%[2]s' WHERE agent_id = '%[3]s'`, checksum, state, agentID))
}

func TestUnfreeze_KeepsUnmetDependencies(t *testing.T) {
	db, v1 := twoRings(t)
	if err := FreezeGroupGate(db, "sqlite", 2, "admin", "check"); err != nil {
		t.Fatal(err)
	}
	if err := UnfreezeGroupGate(db, "sqlite", 2, "admin", "done"); err != nil {
		t.Fatal(err)
	}
	if !pullBlocked(t, db, "p1") {
		t.Fatal("unfreezing must not open a ring whose dependency has not applied the version")
	}
	if g, _ := GetGroupGate(db, 2); g.State != GateStateClosed || g.FrozenManually {
		t.Fatalf("gate after unfreeze: state=%s frozen=%v", g.State, g.FrozenManually)
	}

	reportConfig(t, db, "d1", v1, "Success")
	if err := FreezeGroupGate(db, "sqlite", 2, "admin", "check"); err != nil {
		t.Fatal(err)
	}
	if err := UnfreezeGroupGate(db, "sqlite", 2, "admin", "done"); err != nil {
		t.Fatal(err)
	}
	if pullBlocked(t, db, "p1") {
		t.Fatal("unfreezing must open a ring whose conditions are met, without waiting for the monitor")
	}
}

func TestRevert_GoesThroughTheGates(t *testing.T) {
	db, _ := twoRings(t)
	var active int64
	if err := db.QueryRow(`SELECT id FROM configuration_model WHERE name = 'cfg'`).Scan(&active); err != nil {
		t.Fatal(err)
	}
	old := []byte("v0")
	execAll(t, db, `INSERT INTO configuration_model (name, original_name, uploaded_by, mof_file, mof_sha256) VALUES ('cfg-old', 'cfg', 'test', 'v0', '`+MofSHA256(old)+`')`)
	var target int64
	if err := db.QueryRow(`SELECT id FROM configuration_model WHERE name = 'cfg-old'`).Scan(&target); err != nil {
		t.Fatal(err)
	}
	var v1 string
	if err := db.QueryRow(`SELECT mof_sha256 FROM configuration_model WHERE id = ?`, active).Scan(&v1); err != nil {
		t.Fatal(err)
	}
	reportConfig(t, db, "d1", v1, "Success")
	monitorPass(t, db)
	if pullBlocked(t, db, "p1") {
		t.Fatal("setup: prod should be open for v1")
	}

	if err := RevertConfigurationModel(db, "sqlite", "cfg", active, target); err != nil {
		t.Fatal(err)
	}
	if !pullBlocked(t, db, "p1") {
		t.Fatal("prod must wait for dev after a revert")
	}
	if got := currentChecksumForConfig(db, "cfg"); got != MofSHA256(old) {
		t.Fatalf("active checksum = %s, want the reverted version", got)
	}
	monitorPass(t, db)
	if !pullBlocked(t, db, "p1") {
		t.Fatal("prod must stay closed until dev has applied the reverted version")
	}
}

// TestRevert_IsAtomic verifies that a revert that fails leaves the active version
// in place.
func TestRevert_IsAtomic(t *testing.T) {
	db, _ := twoRings(t)
	execAll(t, db, `CREATE TRIGGER refuse BEFORE UPDATE OF needs_recompile ON agents BEGIN SELECT RAISE(ABORT, 'refused'); END`,
		`INSERT INTO configuration_model (name, original_name, uploaded_by, mof_file) VALUES ('cfg-old', 'cfg', 'test', 'v0')`)
	active := int64(countOf(t, db, `SELECT id FROM configuration_model WHERE name = 'cfg'`))
	target := int64(countOf(t, db, `SELECT id FROM configuration_model WHERE name = 'cfg-old'`))
	if err := RevertConfigurationModel(db, "sqlite", "cfg", active, target); err == nil {
		t.Fatal("expected an error")
	}
	if n := countOf(t, db, `SELECT id FROM configuration_model WHERE name = 'cfg'`); int64(n) != active {
		t.Fatal("a failed revert must leave the active version in place")
	}
}

func TestAutoFreeze_ReleasesTheCorrection(t *testing.T) {
	db, v1 := twoRings(t)
	if err := SetAgentServedConfig(db, "sqlite", "d1", "cfg", v1); err != nil {
		t.Fatal(err)
	}
	reportConfig(t, db, "d1", v1, "Failure")
	monitorPass(t, db)
	if g, _ := GetGroupGate(db, 1); g.State != GateStateFrozen {
		t.Fatalf("a failing version must freeze its ring, state=%s", g.State)
	}

	// The correction is published while the node keeps reporting its old failure.
	v2 := seedConfig(t, db, "cfg", "v2")
	if _, err := BumpConfigRevision(db); err != nil {
		t.Fatal(err)
	}
	monitorPass(t, db)
	if pullBlocked(t, db, "d1") {
		t.Fatal("the ring must be able to fetch the correction")
	}

	// Being served the correction is not a failure of the correction.
	if err := SetAgentServedConfig(db, "sqlite", "d1", "cfg", v2); err != nil {
		t.Fatal(err)
	}
	monitorPass(t, db)
	if pullBlocked(t, db, "d1") {
		t.Fatal("the ring must stay open until the correction itself fails")
	}

	// A failure reported without a checksum still counts for the served version.
	execAll(t, db, `UPDATE agents SET state = 'Failure' WHERE agent_id = 'd1'`)
	monitorPass(t, db)
	if g, _ := GetGroupGate(db, 1); g.State != GateStateFrozen {
		t.Fatalf("a failing correction must freeze the ring again, state=%s", g.State)
	}
}

func TestDeleteGroup_AlreadyEvaluated(t *testing.T) {
	db, _ := twoRings(t)
	if n := countOf(t, db, `SELECT COUNT(*) FROM ring_deployment_members`); n == 0 {
		t.Fatal("setup: expected pinned members")
	}
	if err := DeleteGroup(db, 1); !errors.Is(err, ErrGroupHasDependents) {
		t.Fatalf("DeleteGroup(dev) = %v, want ErrGroupHasDependents", err)
	}
	if n := countOf(t, db, `SELECT COUNT(*) FROM agent_group_assignments WHERE group_id = 1`); n != 1 {
		t.Fatal("a refused deletion must not remove anything")
	}
	if err := DeleteGroup(db, 2); err != nil {
		t.Fatalf("DeleteGroup(prod): %v", err)
	}
	for _, table := range []string{"group_gate", "group_gate_events", "group_dependencies", "group_rollout_policy", "ring_deployment_members", "agent_group_assignments", "group_rules"} {
		if n := countOf(t, db, `SELECT COUNT(*) FROM `+table+` WHERE group_id = 2`); n != 0 {
			t.Errorf("%s keeps %d row(s)", table, n)
		}
	}
	if err := DeleteGroup(db, 1); err != nil {
		t.Fatalf("DeleteGroup(dev) once prod is gone: %v", err)
	}
}

func TestImportedCommitMarker(t *testing.T) {
	db := openMigratedSQLite(t)
	m := ImportedCommitMarker{DB: db}
	execAll(t, db, `DELETE FROM configuration_repo_settings`)
	if err := m.Set("abc"); err == nil {
		t.Fatal("Set must fail without a settings row")
	}
	execAll(t, db, `INSERT INTO configuration_repo_settings (id) VALUES (1)`)
	if _, known, err := m.Get(); err != nil || known {
		t.Fatalf("new marker: known=%v err=%v", known, err)
	}
	for _, want := range []string{"", "abc"} {
		if err := m.Set(want); err != nil {
			t.Fatal(err)
		}
		if got, known, err := m.Get(); err != nil || !known || got != want {
			t.Fatalf("Get = %q, %v, %v, want %q", got, known, err, want)
		}
	}
	// Saving the settings from the console must not lose the marker.
	if err := SaveConfigurationRepoSettings(db, "sqlite", ConfigurationRepoSettings{URL: "https://example.invalid/r.git"}); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := m.Get(); got != "abc" {
		t.Fatalf("marker after a settings change = %q", got)
	}
}
