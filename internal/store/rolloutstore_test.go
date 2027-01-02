package store_test

import (
	"testing"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// TestRolloutStore_PauseAndDependencies exercises the mutating RolloutStore paths
// (OPT6/F24): SetGroupDeploymentPaused toggles the global pause, and
// AddGroupDependency/RemoveGroupDependency manage the ring dependency edges.
func TestRolloutStore_PauseAndDependencies(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	for _, stmt := range []string{
		`CREATE TABLE dsc_settings (id INTEGER PRIMARY KEY AUTOINCREMENT, group_deployment_paused INTEGER DEFAULT 0)`,
		`CREATE TABLE group_dependencies (group_id INTEGER NOT NULL, depends_on_group_id INTEGER NOT NULL)`,
	} {
		if _, err := database.Exec(stmt); err != nil {
			t.Fatalf("create table: %v", err)
		}
	}
	if _, err := database.Exec(`INSERT INTO dsc_settings (id, group_deployment_paused) VALUES (1, 0)`); err != nil {
		t.Fatalf("seed dsc_settings: %v", err)
	}
	s := store.NewRolloutStore(database, "sqlite")

	if err := s.SetGroupDeploymentPaused(true); err != nil {
		t.Fatalf("SetGroupDeploymentPaused: %v", err)
	}
	if on, err := store.RolloutPauseSwitch(database); err != nil || !on {
		t.Fatal("expected the pause = true after set")
	}
	if err := s.SetGroupDeploymentPaused(false); err != nil {
		t.Fatalf("SetGroupDeploymentPaused false: %v", err)
	}
	if on, err := store.RolloutPauseSwitch(database); err != nil || on {
		t.Fatal("expected the pause = false after clear")
	}

	if err := s.AddGroupDependency(1, 2); err != nil {
		t.Fatalf("AddGroupDependency: %v", err)
	}
	if err := s.AddGroupDependency(2, 3); err != nil {
		t.Fatalf("AddGroupDependency 2->3: %v", err)
	}
	if err := s.AddGroupDependency(1, 1); err == nil {
		t.Fatal("expected a self-dependency to be rejected")
	}
	deps, err := s.ListGroupDependencies(1)
	if err != nil || len(deps) != 1 || deps[0] != 2 {
		t.Fatalf("ListGroupDependencies(1): %v err=%v", deps, err)
	}
	dependents, err := s.ListGroupDependents(2)
	if err != nil || len(dependents) != 1 || dependents[0] != 1 {
		t.Fatalf("ListGroupDependents(2): %v err=%v", dependents, err)
	}

	if err := s.RemoveGroupDependency(1, 2); err != nil {
		t.Fatalf("RemoveGroupDependency: %v", err)
	}
	deps, _ = s.ListGroupDependencies(1)
	if len(deps) != 0 {
		t.Fatalf("expected no dependencies after remove, got %v", deps)
	}
}
