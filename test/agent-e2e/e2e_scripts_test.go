package agent_e2e

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/engine"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
	"github.com/openinfraops/powershell-dsc-pullserver/test/agent-scripts/pstest"
)

// scriptNode is a node whose whole chain is real except DSC itself: the embedded
// scripts run in PowerShell with the stubs, then the real adapter, engine, client
// and server handlers.
type scriptNode struct {
	srv   *e2eSrv
	eng   *engine.Engine
	bench *pstest.Bench
	store *state.Store
	jobs  int
}

func newScriptNode(t *testing.T, mof []byte) (*scriptNode, string) {
	t.Helper()
	bench := pstest.New(t)
	srv := startServerWrapped(t)
	checksum := seedConfig(t, srv.db, "app", mof)
	seedAgent(t, srv.db, e2eAgentID, e2eNodeName, "Pending", "app")
	disableQuarantine(t, srv.db)
	enableRollout(t, srv.db)
	mustExecDB(t, srv.db, `UPDATE dsc_settings SET drift_enabled = 1 WHERE id = 1`)
	eng, _, st, _, _ := newE2EEngine(t, srv, false)
	n := &scriptNode{srv: srv, eng: eng, bench: bench, store: st}
	eng.Script = engine.NewScripter(bench.Runner)
	eng.Now = time.Now
	eng.NewJobID = func() string { n.jobs++; return fmt.Sprintf("00000000-0000-4000-8000-%012d", n.jobs) }
	return n, checksum
}

// serverView is what the server knows of the node.
func serverView(t *testing.T, db *sql.DB) (nodeState, applied string, openDrifts int) {
	t.Helper()
	var cs sql.NullString
	if err := db.QueryRow(`SELECT state, applied_config_checksum FROM agents WHERE agent_id = ?`, e2eAgentID).Scan(&nodeState, &cs); err != nil {
		t.Fatalf("read agent: %v", err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM drift_events WHERE agent_id = ? AND status = 'open'`, e2eAgentID).Scan(&openDrifts); err != nil {
		t.Fatalf("read drifts: %v", err)
	}
	return nodeState, cs.String, openDrifts
}

func (n *scriptNode) check(t *testing.T, step, wantState, wantChecksum string, wantDrifts int) {
	t.Helper()
	st, cs, drifts := serverView(t, n.srv.db)
	if st != wantState || cs != wantChecksum || drifts != wantDrifts {
		t.Fatalf("%s: server has state=%q checksum=%q open drifts=%d, want %q %q %d", step, st, cs, drifts, wantState, wantChecksum, wantDrifts)
	}
}

// TestScriptOutputFeedsServer runs the real scripts up to the real server: an
// apply makes the node Success with the checksum of the MOF, idle cycles and
// checks keep it so without opening a drift, a monitored drift opens exactly one
// and a refresh does not close it.
func TestScriptOutputFeedsServer(t *testing.T) {
	n, checksum := newScriptNode(t, []byte("// mof app"))
	ctx := context.Background()
	run := func(step string, fn func(context.Context) error) {
		t.Helper()
		if err := fn(ctx); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
	}
	run("apply", n.eng.Run)
	n.check(t, "after the apply", "Success", checksum, 0)
	run("idle refresh", n.eng.Run)
	n.check(t, "after an idle refresh", "Success", checksum, 0)
	for i := 0; i < 3; i++ {
		run("check", n.eng.RunConsistency)
		run("refresh", n.eng.Run)
	}
	n.check(t, "after alternating checks and refreshes", "Success", checksum, 0)

	n.bench.Env["DSC_STUB_TEST"] = "drift"
	run("monitored drift", n.eng.RunConsistency)
	n.check(t, "after a monitored drift", "Success", checksum, 1)
	if st, _ := n.store.Load(); st.LastRun.Result != state.ResultDrift {
		t.Fatalf("local result = %q, want drift", st.LastRun.Result)
	}
	run("refresh during the drift", n.eng.Run)
	n.check(t, "after a refresh during the drift", "Success", checksum, 1)

	n.bench.Env["DSC_STUB_TEST"] = "ok"
	run("check after the drift", n.eng.RunConsistency)
	n.check(t, "after the drift ended", "Success", checksum, 0)
}

// TestFailedScriptReachesServer: a resource that fails makes the node Failure on
// the server, with the reason, and the MOF is not recorded as applied.
func TestFailedScriptReachesServer(t *testing.T) {
	n, checksum := newScriptNode(t, []byte("// mof app"))
	n.bench.Env["DSC_STUB_START"] = "throw"
	n.bench.Env["DSC_STUB_RUN"] = "failure"
	n.bench.Env["DSC_STUB_TEST"] = "drift"
	if err := n.eng.Run(context.Background()); err == nil {
		t.Fatal("Run must fail when a resource failed")
	}
	n.check(t, "after a failed apply", "Failure", checksum, 0)
	var errs string
	if err := n.srv.db.QueryRow(`SELECT errors FROM reports WHERE agent_id = ? ORDER BY id DESC`, e2eAgentID).Scan(&errs); err != nil {
		t.Fatalf("read report: %v", err)
	}
	if !strings.Contains(errs, "resource failed") {
		t.Fatalf("the report does not say why: %s", errs)
	}
	if st, _ := n.store.Load(); st.Configs["app"].Checksum != "" {
		t.Fatalf("a failed apply was recorded as applied: %+v", st.Configs["app"])
	}
}

// TestAccentedErrorReachesServer: the message of a French node is intact in the
// Errors and in the StatusData entry that the server stores.
func TestAccentedErrorReachesServer(t *testing.T) {
	n, _ := newScriptNode(t, []byte("// mof app"))
	n.bench.Env["DSC_STUB_START"] = "throw"
	n.bench.Env["DSC_STUB_RUN"] = "failure"
	n.bench.Env["DSC_STUB_TEST"] = "drift"
	n.bench.Env["DSC_STUB_ERROR"] = "accent"
	_ = n.eng.Run(context.Background())
	var rawErrors, rawData string
	if err := n.srv.db.QueryRow(`SELECT errors, status_data FROM reports WHERE agent_id = ? ORDER BY id DESC`, e2eAgentID).Scan(&rawErrors, &rawData); err != nil {
		t.Fatalf("read report: %v", err)
	}
	const want = `accès refusé "C:\temp" €`
	var errs, data []string
	var entry struct{ Error string }
	if err := errors.Join(json.Unmarshal([]byte(rawErrors), &errs), json.Unmarshal([]byte(rawData), &data)); err != nil || len(data) != 1 {
		t.Fatalf("stored report: %v, %d entries", err, len(data))
	}
	if err := json.Unmarshal([]byte(data[0]), &entry); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(errs, want) || entry.Error != want {
		t.Fatalf("errors = %q, entry error = %q, want %q", errs, entry.Error, want)
	}
}
