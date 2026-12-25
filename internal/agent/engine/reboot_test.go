package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
	"github.com/openinfraops/powershell-dsc-pullserver/test/agent-scripts/pstest"
)

// fakeMachine is a machine that restarts when it is told to, if auto is set.
type fakeMachine struct {
	boot      time.Time
	auto      bool
	err       error
	triggered int
	onTrigger func()
}

func (m *fakeMachine) TriggerReboot(context.Context) error {
	if m.err != nil {
		return m.err
	}
	m.triggered++
	if m.onTrigger != nil {
		m.onTrigger()
	}
	if m.auto {
		m.reboot()
	}
	return nil
}
func (m *fakeMachine) BootTime() (time.Time, error) { return m.boot, nil }
func (m *fakeMachine) reboot()                      { m.boot = m.boot.Add(time.Hour) }

type fakeStater struct {
	states []string // one per call, the last one stays
	calls  int
}

func (f *fakeStater) LCMState(context.Context) (string, error) {
	s := f.states[min(f.calls, len(f.states)-1)]
	f.calls++
	return s, nil
}

// rebootNode is a node whose configuration "web" is served by the server; the MOF
// has a real SHA-256 so the stored copy is verified.
type rebootNode struct {
	t      *testing.T
	e      *Engine
	pull   *fakePuller
	script *fakeScripter
	st     *fakeState
	m      *fakeMachine
	lcm    *fakeStater
	mof    []byte
}

func newRebootNode(t *testing.T, mode string) *rebootNode {
	t.Helper()
	n := &rebootNode{t: t, mof: []byte("// mof v1"), m: &fakeMachine{boot: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}, lcm: &fakeStater{states: []string{"Idle"}}}
	n.pull = &fakePuller{}
	n.e, n.script, n.st = newTestEngine(t, n.pull)
	n.e.Reboot, n.e.LCM = n.m, n.lcm
	n.e.Sleep = func(context.Context, time.Duration) error { return nil }
	n.e.Config.Policy.RebootIfNeeded = true
	n.e.Config.Policy.ConfigurationMode = mode
	n.serve(n.mof)
	n.asks(true)
	return n
}

// serve makes the server offer this MOF; the action is OK once it is applied.
func (n *rebootNode) serve(mof []byte) {
	n.mof = mof
	n.pull.mof, n.pull.mofChecksum = mof, sha256Hex(mof)
}

// asks sets whether an apply asks for a reboot. The status of the last DSC run goes
// on saying so afterwards, as on a node.
func (n *rebootNode) asks(reboot bool) {
	n.script.applyResult = ApplyResult{Status: "Success", RebootRequested: reboot}
	n.script.runStatus = RunStatus{Status: "Success", RebootRequested: reboot}
}

func (n *rebootNode) refresh() {
	n.t.Helper()
	n.pull.action = actionGet("web")
	if n.st.st.Configs["web"].Checksum == sha256Hex(n.mof) {
		n.pull.action = actionOK("web")
	}
	n.pull.report = nil
	if err := n.e.Run(context.Background()); err != nil {
		n.t.Logf("Run: %v", err)
	}
}

func (n *rebootNode) consistency() {
	n.t.Helper()
	n.pull.report = nil
	if err := n.e.RunConsistency(context.Background()); err != nil {
		n.t.Logf("RunConsistency: %v", err)
	}
}

func (n *rebootNode) want(step string, applies, reboots int, pending bool) {
	n.t.Helper()
	if n.script.applyCount != applies || n.m.triggered != reboots {
		n.t.Fatalf("%s: %d applies and %d reboots, want %d and %d", step, n.script.applyCount, n.m.triggered, applies, reboots)
	}
	if (n.st.st.Reboot != nil) != pending {
		n.t.Fatalf("%s: reboot state = %+v, want pending = %v", step, n.st.st.Reboot, pending)
	}
}

func (n *rebootNode) wantReport(step, wire string, reboot bool) {
	n.t.Helper()
	r := n.pull.report
	if r == nil || r.Status != wire || r.RebootRequested != reboot {
		n.t.Fatalf("%s: report = %+v, want %s with RebootRequested = %v", step, r, wire, reboot)
	}
}

// TestIdleCycleNeverReboots: the status of the last DSC run keeps RebootRequested
// after the reboot; only an apply of this run may ask for one.
func TestIdleCycleNeverReboots(t *testing.T) {
	n := newRebootNode(t, "ApplyAndMonitor")
	n.e.Config.Policy.ActionAfterReboot = "StopConfiguration"
	n.refresh()
	n.want("apply", 1, 1, true)
	n.wantReport("apply", "Success", true)
	n.m.reboot()
	n.script.testResult = TestResult{InDesiredState: true}
	for i := 0; i < 3; i++ {
		n.refresh()
		n.want("idle refresh", 1, 1, false)
		n.wantReport("idle refresh", "Success", false)
		n.consistency()
		n.want("check", 1, 1, false)
	}
}

func TestDriftCorrectionReboots(t *testing.T) {
	n := newRebootNode(t, "ApplyAndAutoCorrect")
	n.asks(false)
	n.refresh()
	n.want("apply", 1, 0, false)
	n.asks(true) // the correction of the drift needs a reboot
	n.script.testResult = TestResult{InDesiredState: false}
	n.consistency()
	n.want("drift correction", 2, 1, true)
	n.wantReport("drift correction", "Success", true)
	if n.st.st.LastRun.Result != state.ResultReboot {
		t.Fatalf("last run = %q, want reboot", n.st.st.LastRun.Result)
	}
}

// TestStateSavedBeforeReboot: when Windows is asked to restart, the file already
// says so, with the checksum recorded as applied. A failed request goes back to
// "requested" and is tried again, without another apply.
func TestStateSavedBeforeReboot(t *testing.T) {
	n := newRebootNode(t, "ApplyAndMonitor")
	n.m.err = errors.New("shutdown refused")
	n.refresh()
	n.want("shutdown refused", 1, 0, true)
	if rb := n.st.st.Reboot; rb.Phase != state.RebootRequested || rb.Attempts != 0 {
		t.Fatalf("after a refused shutdown: %+v, want requested and no attempt", rb)
	}
	n.m.err = nil
	n.m.onTrigger = func() {
		st, rb := n.st.st, n.st.st.Reboot
		if rb == nil || rb.Phase != state.RebootTriggered || rb.Attempts != 1 || !rb.BootTimeBefore.Equal(n.m.boot) {
			t.Errorf("saved reboot = %+v, want triggered, one attempt, the boot time", rb)
		}
		if st.Configs["web"].Checksum != sha256Hex(n.mof) || len(st.Runs) == 0 {
			t.Errorf("the apply and the run were not saved before the reboot: %+v", st)
		}
		if n.pull.report == nil {
			t.Error("the report was not sent before the reboot")
		}
	}
	n.refresh()
	n.want("next cycle", 1, 1, true)
	// Triggered but not restarted yet: it is not asked again.
	n.refresh()
	n.want("already triggered", 1, 1, true)
}

func TestReportFailureDoesNotCancelReboot(t *testing.T) {
	n := newRebootNode(t, "ApplyAndMonitor")
	n.pull.reportErr = errors.New("server unreachable")
	n.refresh()
	n.want("report not sent", 1, 1, true)
	kept := filepath.Join(n.e.Work.Root(), storedReportFile)
	if _, err := os.Stat(kept); err != nil {
		t.Fatalf("the report was not kept: %v", err)
	}
	// The server is back at the next start: the kept report is sent, then deleted.
	n.pull.reportErr, n.pull.report = nil, nil
	if err := n.e.ResumeAfterReboot(context.Background()); err != nil {
		t.Fatal(err)
	}
	n.wantReport("next start", "Success", true)
	if _, err := os.Stat(kept); !os.IsNotExist(err) {
		t.Fatalf("the kept report was not deleted: %v", err)
	}
}

// TestResumeAppliesStoredMofWithoutServer: after the reboot the stored MOF is applied
// at once, once the LCM is idle, with an unreachable server.
func TestResumeAppliesStoredMofWithoutServer(t *testing.T) {
	n := newRebootNode(t, "ApplyAndMonitor")
	n.refresh()
	n.want("apply", 1, 1, true)
	n.m.reboot()
	n.asks(false)
	down := errors.New("server unreachable")
	n.pull.reportErr, n.pull.actionErr, n.pull.contentErr = down, down, down
	n.lcm.states = []string{"Busy", "Busy", "Idle"}
	if err := n.e.ResumeAfterReboot(context.Background()); err != nil {
		t.Fatalf("resume: %v", err)
	}
	n.want("resume", 2, 1, false)
	if n.lcm.calls != 3 {
		t.Fatalf("the LCM was read %d times, want 3 (busy, busy, idle)", n.lcm.calls)
	}
	if run := n.st.st.LastRun; run.Type != state.RunTypeResume || run.Result != state.ResultOK {
		t.Fatalf("last run = %+v", run)
	}
}

// TestResumeWaitsForBusyLcm: a LCM that stays busy keeps the reboot noted; the next
// cycle tries again before anything else.
func TestResumeWaitsForBusyLcm(t *testing.T) {
	n := newRebootNode(t, "ApplyAndMonitor")
	n.refresh()
	n.m.reboot()
	n.asks(false)
	n.lcm.states = []string{"Busy"}
	if err := n.e.ResumeAfterReboot(context.Background()); err == nil {
		t.Fatal("a busy LCM must be an error")
	}
	n.want("busy", 1, 1, true)
	n.lcm.states = []string{"Idle"}
	n.consistency()
	n.want("next cycle", 2, 1, false)
}

func TestStopConfigurationWaitsNextCycle(t *testing.T) {
	n := newRebootNode(t, "ApplyAndMonitor")
	n.e.Config.Policy.ActionAfterReboot = "StopConfiguration"
	n.refresh()
	n.m.reboot()
	if err := n.e.ResumeAfterReboot(context.Background()); err != nil {
		t.Fatal(err)
	}
	n.want("start", 1, 1, false)
}

// TestNoReapplyWhileRebootPending: until the machine has rebooted, the same checksum
// is not applied again, the check does not run, and the report says so. Another
// checksum is applied and replaces the reboot.
func TestNoReapplyWhileRebootPending(t *testing.T) {
	n := newRebootNode(t, "ApplyAndAutoCorrect")
	n.refresh()
	n.script.testErr = errors.New("the check must not run")
	n.consistency()
	n.want("check", 1, 1, true)
	n.wantReport("check", "Success", true)
	if got := resourceCount(sentEntry(t, n.pull)); got != 0 {
		t.Fatalf("the report has %d resources, want none", got)
	}
	// The server asks for the same checksum again, and the stored copy is altered.
	if _, err := writeMOFFilePath(t, n.e, "web", sha256Hex(n.mof), []byte("altered")); err != nil {
		t.Fatal(err)
	}
	n.pull.action = actionGet("web")
	if err := n.e.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	n.want("same checksum", 1, 1, true)
	n.wantReport("same checksum", "Success", true)
	if !n.e.store().Matches("web", sha256Hex(n.mof)) {
		t.Fatal("the altered copy was not replaced")
	}
	n.asks(false)
	n.serve([]byte("// mof v2"))
	n.refresh()
	n.want("new checksum", 2, 1, false)
}

// TestExternalRebootClearsPending: the reboot of an administrator or of Windows
// Update counts as well.
func TestExternalRebootClearsPending(t *testing.T) {
	n := newRebootNode(t, "ApplyAndMonitor")
	n.e.Config.Policy.RebootIfNeeded = false
	n.refresh()
	n.want("policy refuses", 1, 0, true)
	n.m.boot = n.m.boot.Add(time.Minute) // within the tolerance: not a reboot
	n.refresh()
	n.want("same boot", 1, 0, true)
	n.m.reboot()
	n.asks(false)
	if err := n.e.ResumeAfterReboot(context.Background()); err != nil {
		t.Fatal(err)
	}
	n.want("rebooted by somebody else", 2, 0, false)
}

// loop runs a node whose configuration asks for a reboot at every apply.
func (n *rebootNode) loop(cycles int) {
	n.m.auto = true
	n.refresh()
	for i := 0; i < cycles; i++ {
		_ = n.e.ResumeAfterReboot(context.Background())
	}
}

func TestRebootLoopStopsAfterFive(t *testing.T) {
	n := newRebootNode(t, "ApplyAndMonitor")
	n.loop(10)
	n.want("loop", 6, 5, true)
	for name, cycle := range map[string]func(){"refresh": n.refresh, "check": n.consistency} {
		cycle()
		n.want(name, 6, 5, true)
		n.wantReport(name, "Failure", true)
		if !reportHas(n.pull.report.AdditionalData, "DscAgentWarning", "reboot-loop") || n.st.st.LastRun.ErrorCode != "reboot_loop" {
			t.Fatalf("%s: additional data = %+v, code = %q", name, n.pull.report.AdditionalData, n.st.st.LastRun.ErrorCode)
		}
	}
}

// TestRebootLoopStopsWithStopConfiguration: the count survives the reboot state,
// which StopConfiguration clears at each start.
func TestRebootLoopStopsWithStopConfiguration(t *testing.T) {
	n := newRebootNode(t, "ApplyAndAutoCorrect")
	n.e.Config.Policy.ActionAfterReboot = "StopConfiguration"
	n.m.auto = true
	n.script.testResult = TestResult{InDesiredState: false} // drifts again after each reboot
	n.refresh()
	for i := 0; i < 10; i++ {
		_ = n.e.ResumeAfterReboot(context.Background())
		n.consistency()
	}
	if n.m.triggered != maxReboots {
		t.Fatalf("%d reboots, want %d", n.m.triggered, maxReboots)
	}
}

func TestNewChecksumResetsRebootCounter(t *testing.T) {
	n := newRebootNode(t, "ApplyAndMonitor")
	n.loop(10)
	n.m.auto = false
	n.serve([]byte("// mof v2"))
	n.refresh()
	n.want("new checksum", 7, 6, true)
	if rb := n.st.st.Reboot; rb.Attempts != 1 || rb.Checksum != sha256Hex(n.mof) {
		t.Fatalf("reboot = %+v, want the first attempt for the new checksum", rb)
	}
	// An apply that does not ask for a reboot resets the counter too.
	n.asks(false)
	n.m.reboot()
	_ = n.e.ResumeAfterReboot(context.Background())
	if c := n.st.st.Configs["web"]; c.RebootCount != 0 || n.st.st.Reboot != nil {
		t.Fatalf("counter = %d, reboot = %+v", c.RebootCount, n.st.st.Reboot)
	}
}

func TestPolicyFalseReportsButNeverReboots(t *testing.T) {
	n := newRebootNode(t, "ApplyAndMonitor")
	n.e.Config.Policy.RebootIfNeeded = false
	n.refresh()
	n.wantReport("apply", "Success", true)
	for i := 0; i < 8; i++ {
		n.refresh()
		n.wantReport("refresh", "Success", true)
		n.consistency()
		n.wantReport("check", "Success", true)
	}
	n.want("policy false", 1, 0, true)
	if rb := n.st.st.Reboot; rb.Phase != state.RebootRequested || rb.Attempts != 0 {
		t.Fatalf("reboot = %+v, want requested", rb)
	}
}

// TestFailedApplyWaitingForRebootIsNotApplied: a reboot asked by a failed apply does
// not record the checksum as applied, and does not hide the failure.
func TestFailedApplyWaitingForReboot(t *testing.T) {
	n := newRebootNode(t, "ApplyAndMonitor")
	n.script.applyResult = ApplyResult{Status: "Failure", RebootRequested: true}
	n.script.runStatus = RunStatus{Status: "Failure", RebootRequested: true}
	n.refresh()
	n.want("failed apply", 1, 1, true)
	n.wantReport("failed apply", "Failure", true)
	n.refresh()
	n.want("still waiting", 1, 1, true)
	n.wantReport("still waiting", "Failure", true)
	n.m.reboot()
	n.asks(false)
	if err := n.e.ResumeAfterReboot(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n.want("resume", 2, 1, false); n.st.st.Configs["web"].Checksum != sha256Hex(n.mof) {
		t.Fatalf("the resumed configuration is not recorded as applied: %+v", n.st.st.Configs["web"])
	}
}

// TestApplyAlwaysPassesForce runs the real adapter and the real apply.ps1.
func TestApplyAlwaysPassesForce(t *testing.T) {
	bench := pstest.New(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "node.mof"), []byte("// mof"), 0o600); err != nil {
		t.Fatal(err)
	}
	var s Scripter = &scriptAdapter{r: bench.Runner}
	if res, err := s.Apply(context.Background(), dir); err != nil || res.Status != "Success" {
		t.Fatalf("Apply = %+v, %v", res, err)
	}
	calls, err := os.ReadFile(filepath.Join(bench.Env["DSC_STUB_DIR"], "calls.txt"))
	if err != nil || !strings.Contains(string(calls), "Force=True") {
		t.Fatalf("Start-DscConfiguration was not called with -Force: %s (%v)", calls, err)
	}
}
