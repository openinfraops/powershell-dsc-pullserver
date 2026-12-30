package dsc

import (
	"database/sql"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/service"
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

// repositoryForTest sets a repository, with the compilation of new nodes on or off.
func repositoryForTest(t *testing.T, db *sql.DB, onRegistration bool) {
	t.Helper()
	if err := store.SaveConfigurationRepoSettings(db, "sqlite", store.ConfigurationRepoSettings{URL: "https://git.example.test/r.git", Directory: t.TempDir(), CompilerScript: "c.ps1", SyncIntervalMins: 60, CompileOnNodeRegistration: onRegistration}); err != nil {
		t.Fatal(err)
	}
}

// compiledNodes replaces the compiler and returns the names of the nodes compiled.
func compiledNodes(t *testing.T, result error) func() []string {
	t.Helper()
	var mu sync.Mutex
	var names []string
	t.Cleanup(SetCertificateCompiler(func(_ *sql.DB, _, nodeName string) error {
		mu.Lock()
		defer mu.Unlock()
		names = append(names, nodeName)
		return result
	}))
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), names...)
	}
}

// A compilation that nobody asked for is skipped by default: the node stays marked, it
// is not announced as compiled (#7).
func TestAutomaticRecompileKeepsTheMarkWhenOff(t *testing.T) {
	db := testutil.SetupMigratedDB(t)
	testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name, needs_recompile) VALUES ('agent-1', 'node-1', 1)`)
	check := func(step string, want error) {
		t.Helper()
		if err := compileNodeConfig(db, "agent-1", "node-1"); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", step, err, want)
		}
		TriggerNodeRecompileAsync(db, "agent-1", "node-1")
		service.WaitForNodeCompile("node-1", 5*time.Second)
		if got := needsRecompile(t, db, "agent-1"); got != 1 {
			t.Errorf("%s: needs_recompile = %d, want 1", step, got)
		}
	}
	check("no repository", ErrNoRepository)
	repositoryForTest(t, db, false)
	check("setting off", errCompilationOff)
}

// A request of an administrator compiles whatever the setting is.
func TestRecompileNodes(t *testing.T) {
	db := testutil.SetupMigratedDB(t)
	compiled := compiledNodes(t, nil)
	var targets []RecompileTarget
	for _, n := range []string{"1", "2", "3"} {
		testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name, needs_recompile) VALUES (?, ?, 0)`, "agent-"+n, "node-"+n)
		targets = append(targets, RecompileTarget{AgentID: "agent-" + n, NodeName: "node-" + n})
	}
	if err := RecompileNodes(db, targets); !errors.Is(err, ErrNoRepository) {
		t.Fatalf("without a repository: %v", err)
	}
	if n := needsRecompile(t, db, "agent-1"); n != 0 || len(compiled()) != 0 {
		t.Fatalf("without a repository: needs_recompile = %d, compiled %v", n, compiled())
	}

	repositoryForTest(t, db, false)
	if err := RecompileNodes(db, targets[:1]); err != nil {
		t.Fatal(err)
	}
	waitNeedsRecompile(t, db, "agent-1", 0)
	if err := RecompileNodes(db, targets); err != nil {
		t.Fatal(err)
	}
	for _, target := range targets {
		waitNeedsRecompile(t, db, target.AgentID, 0)
	}
	if got := strings.Join(compiled(), " "); got != "node-1 node-1 node-2 node-3" {
		t.Errorf("compiled: %s", got)
	}
}

// A compilation that fails leaves the node marked, even when it was not before.
func TestRecompileNodesFailureKeepsTheMark(t *testing.T) {
	db := testutil.SetupMigratedDB(t)
	compiledNodes(t, errors.New("compiler failure"))
	repositoryForTest(t, db, false)
	testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name, needs_recompile) VALUES ('agent-1', 'node-1', 0)`)
	if err := RecompileNodes(db, []RecompileTarget{{AgentID: "agent-1", NodeName: "node-1"}}); err != nil {
		t.Fatal(err)
	}
	service.WaitForNodeCompile("node-1", 5*time.Second)
	if n := needsRecompile(t, db, "agent-1"); n != 1 {
		t.Errorf("needs_recompile = %d, want 1", n)
	}
}

// A pre-enrolment whose name is held by an active node is left out: it is not marked and
// not compiled, while the other nodes are (#170).
func TestRecompileNodesPreEnrolmentWithActiveNode(t *testing.T) {
	db := testutil.SetupMigratedDB(t)
	compiled := compiledNodes(t, nil)
	repositoryForTest(t, db, false)
	testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name, needs_recompile) VALUES
		('a1', 'Web01', 0), ('TEMP-1', 'WEB01', 1),
		('TEMP-2', 'WEB02', 1),
		('a3', 'Web03', 0), ('TEMP-3', 'WEB03', 1)`)
	testutil.MustExec(t, db, `UPDATE agents SET deleted_at = ? WHERE agent_id = 'a3'`, store.NowValue("sqlite"))

	if err := RecompileNodes(db, []RecompileTarget{
		{AgentID: "TEMP-1", NodeName: "WEB01"},
		{AgentID: "TEMP-2", NodeName: "WEB02"},
		{AgentID: "TEMP-3", NodeName: "WEB03"},
	}); err != nil {
		t.Fatal(err)
	}
	waitNeedsRecompile(t, db, "TEMP-2", 0)
	waitNeedsRecompile(t, db, "TEMP-3", 0)
	if got := strings.Join(compiled(), " "); got != "WEB02 WEB03" {
		t.Errorf("compiled: %s", got)
	}
	if n := needsRecompile(t, db, "TEMP-1"); n != 1 {
		t.Errorf("needs_recompile of the refused pre-enrolment = %d, want 1", n)
	}

	if err := RecompileNodes(db, []RecompileTarget{{AgentID: "TEMP-1", NodeName: "WEB01"}}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(compiled(), " "); got != "WEB02 WEB03" {
		t.Errorf("compiled after a refused node alone: %s", got)
	}
	if n := needsRecompile(t, db, "TEMP-1"); n != 1 {
		t.Errorf("needs_recompile after a refused node alone = %d, want 1", n)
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
