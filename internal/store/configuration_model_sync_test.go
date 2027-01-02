package store

import (
	"database/sql"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/service"
)

func TestImportCompiledConfigurationsVersionsChanges(t *testing.T) {
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	database.SetMaxOpenConns(1)

	for _, statement := range []string{
		`CREATE TABLE configuration_model (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, original_name TEXT, previous_id INTEGER, upload_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP, uploaded_by TEXT NOT NULL, mof_file BLOB NOT NULL, mof_sha256 TEXT NULL, source_commit TEXT NULL, last_usage TIMESTAMP NULL)`,
		`CREATE TABLE agents (agent_id TEXT PRIMARY KEY, state TEXT NOT NULL, config_apply_state TEXT NOT NULL DEFAULT 'unknown', config_apply_checked_at TIMESTAMP NULL)`,
		`CREATE TABLE agent_configurations (agent_id TEXT NOT NULL, configuration_name TEXT NOT NULL)`,
		`INSERT INTO agents (agent_id, state) VALUES ('node-1', 'compliant')`,
		`INSERT INTO agent_configurations (agent_id, configuration_name) VALUES ('node-1', 'example')`,
	} {
		if _, err := database.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}

	first := []service.CompiledConfiguration{{Name: "Example", Data: []byte("mof-v1")}}
	changed, err := ImportCompiledConfigurations(database, first)
	if err != nil || changed != 1 {
		t.Fatalf("first import = (%d, %v), want (1, nil)", changed, err)
	}
	var currentID int64
	if err := database.QueryRow(`SELECT id FROM configuration_model WHERE name = 'example'`).Scan(&currentID); err != nil {
		t.Fatal(err)
	}
	model, err := GetConfigurationModel(database, currentID)
	if err != nil {
		t.Fatalf("load newly imported configuration with NULL last_usage: %v", err)
	}
	if model.LastUsage != nil || string(model.MofFile) != "mof-v1" {
		t.Fatalf("unexpected downloaded model: last_usage=%v mof=%q", model.LastUsage, model.MofFile)
	}
	changed, err = ImportCompiledConfigurations(database, first)
	if err != nil || changed != 0 {
		t.Fatalf("identical import = (%d, %v), want (0, nil)", changed, err)
	}

	second := []service.CompiledConfiguration{{Name: "example", Data: []byte("mof-v2")}}
	changed, err = ImportCompiledConfigurations(database, second)
	if err != nil || changed != 1 {
		t.Fatalf("updated import = (%d, %v), want (1, nil)", changed, err)
	}

	var currentName, currentOriginal, previousName, agentState string
	if err := database.QueryRow(`SELECT name, original_name FROM configuration_model WHERE mof_file = ?`, []byte("mof-v2")).Scan(&currentName, &currentOriginal); err != nil {
		t.Fatal(err)
	}
	if err := database.QueryRow(`SELECT name FROM configuration_model WHERE mof_file = ?`, []byte("mof-v1")).Scan(&previousName); err != nil {
		t.Fatal(err)
	}
	if err := database.QueryRow(`SELECT state FROM agents WHERE agent_id = 'node-1'`).Scan(&agentState); err != nil {
		t.Fatal(err)
	}
	if currentName != "example" || currentOriginal != "example" || previousName == "example" || agentState != "pending_apply" {
		t.Fatalf("unexpected result: current=(%q, %q), previous=%q, agent state=%q", currentName, currentOriginal, previousName, agentState)
	}

	if _, err := database.Exec(`INSERT INTO agents (agent_id, state) VALUES ('node-2', 'compliant')`); err != nil {
		t.Fatal(err)
	}
	changed, err = ImportCompiledConfigurationsAndAssign(database, second, map[string]string{"example": "node-2"})
	if err != nil || changed != 0 {
		t.Fatalf("identical assigned import = (%d, %v), want (0, nil)", changed, err)
	}
	var assignedName, assignedState string
	if err := database.QueryRow(`SELECT configuration_name FROM agent_configurations WHERE agent_id = 'node-2'`).Scan(&assignedName); err != nil {
		t.Fatal(err)
	}
	if err := database.QueryRow(`SELECT state FROM agents WHERE agent_id = 'node-2'`).Scan(&assignedState); err != nil {
		t.Fatal(err)
	}
	if assignedName != "example" || assignedState != "pending_apply" {
		t.Fatalf("unchanged MOF was not assigned: configuration=%q, state=%q", assignedName, assignedState)
	}
}

// A pre-enrolled node (waiting_for_registration) receiving a configuration must
// not move to pending_apply: it stays in pre-enrollment until its effective
// registration. The configuration binding is nevertheless created so the config
// is ready on the first pull.
func TestImportCompiledConfigurationsKeepsPreEnrolledInPreEnrollment(t *testing.T) {
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	database.SetMaxOpenConns(1)

	for _, statement := range []string{
		`CREATE TABLE configuration_model (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, original_name TEXT, previous_id INTEGER, upload_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP, uploaded_by TEXT NOT NULL, mof_file BLOB NOT NULL, mof_sha256 TEXT NULL, source_commit TEXT NULL, last_usage TIMESTAMP NULL)`,
		`CREATE TABLE agents (agent_id TEXT PRIMARY KEY, state TEXT NOT NULL, config_apply_state TEXT NOT NULL DEFAULT 'unknown', config_apply_checked_at TIMESTAMP NULL)`,
		`CREATE TABLE agent_configurations (agent_id TEXT NOT NULL, configuration_name TEXT NOT NULL)`,
		`INSERT INTO agents (agent_id, state) VALUES ('TEMP-pre', 'waiting_for_registration')`,
		`INSERT INTO agents (agent_id, state) VALUES ('node-1', 'compliant')`,
	} {
		if _, err := database.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}

	compiled := []service.CompiledConfiguration{{Name: "example", Data: []byte("mof-v1")}}

	// 1. A pre-enrolled node receives the configuration: it stays in pre-enrollment.
	changed, err := ImportCompiledConfigurationsAndAssign(database, compiled, map[string]string{"example": "TEMP-pre"})
	if err != nil || changed != 1 {
		t.Fatalf("first assigned import = (%d, %v), want (1, nil)", changed, err)
	}
	var state string
	if err := database.QueryRow(`SELECT state FROM agents WHERE agent_id = 'TEMP-pre'`).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "waiting_for_registration" {
		t.Fatalf("pre-enrolled agent must stay waiting_for_registration, got %q", state)
	}
	var assoc int
	if err := database.QueryRow(`SELECT COUNT(*) FROM agent_configurations WHERE agent_id = 'TEMP-pre' AND configuration_name = 'example'`).Scan(&assoc); err != nil {
		t.Fatal(err)
	}
	if assoc != 1 {
		t.Fatalf("pre-enrolled agent should still be associated with the config, got %d", assoc)
	}

	// 2. A regular (non-pre-enrolled) node does move to pending_apply.
	if _, err := database.Exec(`DELETE FROM agent_configurations`); err != nil {
		t.Fatal(err)
	}
	changed, err = ImportCompiledConfigurationsAndAssign(database, compiled, map[string]string{"example": "node-1"})
	if err != nil || changed != 0 {
		t.Fatalf("unchanged assigned import = (%d, %v), want (0, nil)", changed, err)
	}
	if err := database.QueryRow(`SELECT state FROM agents WHERE agent_id = 'node-1'`).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "pending_apply" {
		t.Fatalf("regular agent should be pending_apply, got %q", state)
	}
}

// A node stored in the legacy 'pending_enroll' state (written by older versions)
// must be treated as pre-enrolled: it does not move to pending_apply when
// receiving a configuration.
func TestImportCompiledConfigurationsKeepsLegacyPendingEnrollInPreEnrollment(t *testing.T) {
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	database.SetMaxOpenConns(1)

	for _, statement := range []string{
		`CREATE TABLE configuration_model (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, original_name TEXT, previous_id INTEGER, upload_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP, uploaded_by TEXT NOT NULL, mof_file BLOB NOT NULL, mof_sha256 TEXT NULL, source_commit TEXT NULL, last_usage TIMESTAMP NULL)`,
		`CREATE TABLE agents (agent_id TEXT PRIMARY KEY, state TEXT NOT NULL, config_apply_state TEXT NOT NULL DEFAULT 'unknown', config_apply_checked_at TIMESTAMP NULL)`,
		`CREATE TABLE agent_configurations (agent_id TEXT NOT NULL, configuration_name TEXT NOT NULL)`,
		`INSERT INTO agents (agent_id, state) VALUES ('TEMP-legacy', 'pending_enroll')`,
	} {
		if _, err := database.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}

	compiled := []service.CompiledConfiguration{{Name: "example", Data: []byte("mof-v1")}}
	changed, err := ImportCompiledConfigurationsAndAssign(database, compiled, map[string]string{"example": "TEMP-legacy"})
	if err != nil || changed != 1 {
		t.Fatalf("assigned import = (%d, %v), want (1, nil)", changed, err)
	}
	var state string
	if err := database.QueryRow(`SELECT state FROM agents WHERE agent_id = 'TEMP-legacy'`).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "pending_enroll" {
		t.Fatalf("legacy pre-enrolled agent must stay pending_enroll, got %q", state)
	}
	var assoc int
	if err := database.QueryRow(`SELECT COUNT(*) FROM agent_configurations WHERE agent_id = 'TEMP-legacy' AND configuration_name = 'example'`).Scan(&assoc); err != nil {
		t.Fatal(err)
	}
	if assoc != 1 {
		t.Fatalf("legacy pre-enrolled agent should still be associated with the config, got %d", assoc)
	}
}

// The source commit of each MOF is recorded (#117): it follows the MOF in the history,
// and tells which commit a node runs.
func TestSourceCommitOfEachVersion(t *testing.T) {
	db := setupRolloutDB(t)
	publish := func(mof, commit string) {
		t.Helper()
		if _, err := ImportCompiledConfigurations(db, []service.CompiledConfiguration{{Name: "Web", Data: []byte(mof), Commit: commit}}); err != nil {
			t.Fatal(err)
		}
	}
	commitOf := func(mof string) string {
		t.Helper()
		var commit sql.NullString
		if err := db.QueryRow(`SELECT source_commit FROM configuration_model WHERE mof_sha256 = ?`, MofSHA256([]byte(mof))).Scan(&commit); err != nil {
			t.Fatalf("%s: %v", mof, err)
		}
		return commit.String
	}
	expect := func(step string, want map[string]string) {
		t.Helper()
		for mof, commit := range want {
			if got := commitOf(mof); got != commit {
				t.Errorf("%s: commit of %s = %q, want %q", step, mof, got, commit)
			}
		}
	}

	publish("v1", "")
	expect("published before 2.0.1", map[string]string{"v1": ""})
	publish("v1", "aaa")
	expect("same MOF compiled again", map[string]string{"v1": "aaa"})
	publish("v1", "bbb")
	expect("same MOF in a later commit", map[string]string{"v1": "aaa"})
	publish("v2", "ccc")
	expect("new MOF", map[string]string{"v1": "aaa", "v2": "ccc"})

	// The node was served v2 and still runs v1.
	rolloutSeedAgent(t, db, "n", "node-n", "web", MofSHA256([]byte("v1")), "Success")
	rc3Exec(t, db, `UPDATE agents SET served_config_checksum = ? WHERE agent_id = 'n'`, MofSHA256([]byte("v2")))
	all, err := DeploymentStatuses(db, time.Now().UTC(), DefaultSilentAfter)
	if err != nil {
		t.Fatal(err)
	}
	if d := all["n"]; d.TargetCommit != "ccc" || d.ServedCommit != "ccc" || d.AppliedCommit != "aaa" {
		t.Errorf("target %q, served %q, applied %q, want ccc, ccc, aaa", d.TargetCommit, d.ServedCommit, d.AppliedCommit)
	}

	// A MOF sent by hand has no commit, and the version it replaces keeps its own.
	var id, old int64
	if err := db.QueryRow(`SELECT id, previous_id FROM configuration_model WHERE name = 'web'`).Scan(&id, &old); err != nil {
		t.Fatal(err)
	}
	if _, err := UpdateConfigurationModel(db, &schema.ConfigurationModel{ID: id, UploadedBy: "admin", MofFile: []byte("v3")}); err != nil {
		t.Fatal(err)
	}
	expect("MOF sent by hand", map[string]string{"v1": "aaa", "v2": "ccc", "v3": ""})
	if err := RevertConfigurationModel(db, "sqlite", "web", id, old); err != nil {
		t.Fatal(err)
	}
	if all, err = DeploymentStatuses(db, time.Now().UTC(), DefaultSilentAfter); err != nil {
		t.Fatal(err)
	}
	if d := all["n"]; d.TargetCommit != "aaa" {
		t.Errorf("target commit after the revert = %q, want aaa", d.TargetCommit)
	}
}
