package dsc

import (
	"database/sql"
	"testing"
	"time"

	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/testutil"
)

// needsRecompile reads the needs_recompile flag for an agent.
func needsRecompile(t *testing.T, db *sql.DB, agentID string) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT needs_recompile FROM agents WHERE agent_id = ?`, agentID).Scan(&n); err != nil {
		t.Fatalf("read needs_recompile for %s: %v", agentID, err)
	}
	return n
}

// waitNeedsRecompile polls until the agent's needs_recompile flag reaches want.
// The batch trigger marks the compile start inside its goroutine, so
// service.WaitForNodeCompile can return before the goroutine has begun; polling
// the flag makes the assertion race-free.
func waitNeedsRecompile(t *testing.T, db *sql.DB, agentID string, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if needsRecompile(t, db, agentID) == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("needs_recompile for %s never reached %d (got %d)", agentID, want, needsRecompile(t, db, agentID))
}

// TestTriggerNodeRecompilesAsyncEmpty verifies that an empty target list is a
// no-op (returns without spawning a goroutine or touching the database).
func TestTriggerNodeRecompilesAsyncEmpty(t *testing.T) {
	db := testutil.SetupMigratedDB(t)
	TriggerNodeRecompilesAsync(db, nil) // must not panic, must not spawn work
	TriggerNodeRecompilesAsync(db, []RecompileTarget{})
	// The database is still usable afterwards.
	testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name) VALUES ('a', 'n')`)
}

// TestTriggerNodeRecompilesAsyncResetsFlag seeds an agent with needs_recompile=1,
// triggers a single-node recompile and asserts the flag is reset to 0 once the
// (quick, no-op because compilation is not configured) background job finishes.
func TestTriggerNodeRecompilesAsyncResetsFlag(t *testing.T) {
	db := testutil.SetupMigratedDB(t)
	testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name, needs_recompile) VALUES ('agent-1', 'node-1', 1)`)

	TriggerNodeRecompileAsync(db, "agent-1", "node-1")
	waitNeedsRecompile(t, db, "agent-1", 0)

	if got := needsRecompile(t, db, "agent-1"); got != 0 {
		t.Fatalf("needs_recompile for agent-1 = %d, want 0 after recompile", got)
	}
}

// TestTriggerNodeRecompilesAsyncBatch seeds two agents, triggers a batch
// recompile for both and asserts each flag is reset. Compilation is not
// configured (no configuration_repo_settings row), so each target completes as a
// quick no-op and the two are processed sequentially without panicking.
func TestTriggerNodeRecompilesAsyncBatch(t *testing.T) {
	db := testutil.SetupMigratedDB(t)
	testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name, needs_recompile) VALUES ('agent-1', 'node-1', 1)`)
	testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name, needs_recompile) VALUES ('agent-2', 'node-2', 1)`)

	TriggerNodeRecompilesAsync(db, []RecompileTarget{
		{AgentID: "agent-1", NodeName: "node-1"},
		{AgentID: "agent-2", NodeName: "node-2"},
	})
	waitNeedsRecompile(t, db, "agent-1", 0)
	waitNeedsRecompile(t, db, "agent-2", 0)

	if got := needsRecompile(t, db, "agent-1"); got != 0 {
		t.Fatalf("needs_recompile for agent-1 = %d, want 0", got)
	}
	if got := needsRecompile(t, db, "agent-2"); got != 0 {
		t.Fatalf("needs_recompile for agent-2 = %d, want 0", got)
	}
}

// With the deployment rings, a node compiled alone must not get a commit that the rings
// upstream did not validate (#53).
func TestNodeRepoConfigFollowsTheRings(t *testing.T) {
	db := testutil.SetupMigratedDB(t)
	for _, rings := range []bool{false, true} {
		testutil.MustExec(t, db, `UPDATE dsc_settings SET group_deployment_enabled = ? WHERE id = 1`, rings)
		cfg, err := nodeRepoConfig(db, store.ConfigurationRepoSettings{})
		if err != nil {
			t.Fatal(err)
		}
		if cfg.NodeFromImportedCommit != rings || cfg.ImportedCommit == nil {
			t.Errorf("rings=%v: NodeFromImportedCommit=%v", rings, cfg.NodeFromImportedCommit)
		}
	}
	// When the switch cannot be read, the node is not compiled.
	db.Close()
	if _, err := nodeRepoConfig(db, store.ConfigurationRepoSettings{}); err == nil {
		t.Error("the error is not returned")
	}
}
