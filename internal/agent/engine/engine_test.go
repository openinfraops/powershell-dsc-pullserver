package engine

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/modules"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/mofstore"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/paths"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/report"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// --- fakes ---

type fakePuller struct {
	action       *ActionResponse
	actionQueue  []*ActionResponse
	actionErr    error
	mof          []byte
	mofChecksum  string
	mofByConfig  map[string]string // config name -> checksum (per-config downloads)
	contentErr   error
	contentCalls int
	moduleZip    []byte
	moduleErr    error
	report       *report.WireReport
	reportErr    error
	sentStatuses []ClientStatus
}

func (f *fakePuller) GetDscAction(ctx context.Context, agentID string, statuses []ClientStatus) (*ActionResponse, error) {
	f.sentStatuses = statuses
	if f.actionErr != nil {
		return nil, f.actionErr
	}
	if len(f.actionQueue) > 0 {
		next := f.actionQueue[0]
		f.actionQueue = f.actionQueue[1:]
		return next, nil
	}
	return f.action, nil
}
func (f *fakePuller) ConfigurationContent(ctx context.Context, agentID, configName string) ([]byte, string, error) {
	f.contentCalls++
	if f.contentErr != nil {
		return nil, "", f.contentErr
	}
	if f.mofByConfig != nil {
		if cs, ok := f.mofByConfig[configName]; ok {
			return f.mof, cs, nil
		}
	}
	if f.mofChecksum == "" {
		f.mofChecksum = "abcdef"
	}
	return f.mof, f.mofChecksum, nil
}
func (f *fakePuller) ModuleContent(ctx context.Context, moduleName, moduleVersion, checksum string) ([]byte, string, error) {
	if f.moduleErr != nil {
		return nil, "", f.moduleErr
	}
	return f.moduleZip, "deadbeef", nil
}
func (f *fakePuller) SendReport(ctx context.Context, agentID string, rep report.WireReport) error {
	f.report = &rep
	return f.reportErr
}

type fakeScripter struct {
	applyErr      error
	applyResult   ApplyResult
	applyCalled   bool
	applyCount    int
	applyErrs     []error // per apply-call error; nil entries succeed
	lastRunDir    string
	runMofPresent bool
	testResult    TestResult
	testErr       error
	runStatus     RunStatus
	reportErr     error
}

func (f *fakeScripter) Apply(ctx context.Context, runDir string) (ApplyResult, error) {
	f.applyCalled = true
	f.applyCount++
	idx := f.applyCount - 1
	f.lastRunDir = runDir
	f.runMofPresent = mofInDir(runDir)
	if f.applyErr != nil {
		return ApplyResult{}, f.applyErr
	}
	if idx < len(f.applyErrs) && f.applyErrs[idx] != nil {
		return ApplyResult{}, f.applyErrs[idx]
	}
	if f.applyResult.Status == "" {
		f.applyResult.Status = "Success"
	}
	return f.applyResult, nil
}
func (f *fakeScripter) TestState(ctx context.Context) (TestResult, error) {
	if f.testErr != nil {
		return TestResult{}, f.testErr
	}
	return f.testResult, nil
}
func (f *fakeScripter) Report(ctx context.Context) (RunStatus, error) {
	if f.reportErr != nil {
		return RunStatus{}, f.reportErr
	}
	if f.runStatus.Status == "" {
		f.runStatus.Status = "Success"
	}
	return f.runStatus, nil
}

type fakeModules struct {
	installed []modules.Installed
	present   []string // "name version"
	ready     error
	err       error
}

func (f *fakeModules) Install(name, version string, zipBytes []byte, expectedChecksum string) (modules.Installed, error) {
	if f.err != nil {
		return modules.Installed{}, f.err
	}
	inst := modules.Installed{Name: name, Version: version, Dir: filepath.Join("mods", name)}
	f.installed = append(f.installed, inst)
	return inst, nil
}

func (f *fakeModules) Ready() error { return f.ready }

func (f *fakeModules) Present(name, version string) bool {
	return slices.Contains(f.present, name+" "+version)
}

type fakeState struct {
	st  state.State
	err error
}

// The store keeps its own copy, like a file: a change of the engine is visible only
// once it is saved.
func (f *fakeState) Load() (state.State, error) { return cloneState(f.st), f.err }
func (f *fakeState) Save(st state.State) error {
	if f.err != nil {
		return f.err
	}
	f.st = cloneState(st)
	return nil
}
func (f *fakeState) Update(fn func(*state.State) error) error {
	st := cloneState(f.st)
	if err := fn(&st); err != nil {
		return err
	}
	return f.Save(st)
}

func cloneState(st state.State) state.State {
	raw, err := json.Marshal(st)
	if err != nil {
		panic(err)
	}
	var out state.State
	if err := json.Unmarshal(raw, &out); err != nil {
		panic(err)
	}
	if out.Configs == nil {
		out.Configs = map[string]state.ConfigState{}
	}
	return out
}

// --- helpers ---

const testJobID = "11111111-1111-1111-1111-111111111111"

func newTestEngine(t *testing.T, pull *fakePuller) (*Engine, *fakeScripter, *fakeState) {
	t.Helper()
	script := &fakeScripter{}
	var st state.State
	st.Enrolled = true
	st.AgentID = testAgentID
	st.ConfigNames = []string{"web"}
	st.Configs = map[string]state.ConfigState{}
	stState := &fakeState{st: st}
	cfg := config.Default()
	cfg.ServerURL = "https://pull.example.com"
	layout, err := paths.New(filepath.Join(t.TempDir(), "work"), "localhost")
	if err != nil {
		t.Fatalf("paths.New: %v", err)
	}
	e := New(testAgentID, cfg, layout, pull, script, &fakeModules{}, stState, nil)
	e.Now = func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }
	e.NewJobID = func() string { return testJobID }
	return e, script, stState
}

func testActionApply() *ActionResponse {
	return &ActionResponse{
		NodeStatus: "Apply",
		Details:    []ActionDetail{{ConfigurationName: "web", Status: "GetConfiguration"}},
	}
}

// --- tests ---

func TestRunNotEnrolled(t *testing.T) {
	pull := &fakePuller{action: &ActionResponse{NodeStatus: "OK"}}
	script := &fakeScripter{}
	st := &fakeState{st: state.Default()} // not enrolled
	cfg := config.Default()
	cfg.ServerURL = "https://pull.example.com"
	layout, _ := paths.New(t.TempDir(), "localhost")
	e := New(testAgentID, cfg, layout, pull, script, &fakeModules{}, st, nil)
	if err := e.Run(context.Background()); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("Run = %v, want ErrNotEnrolled", err)
	}
}

func TestRunAppliesAndReports(t *testing.T) {
	pull := &fakePuller{action: testActionApply(), mof: []byte("// mof")}
	e, script, stState := newTestEngine(t, pull)
	if err := e.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !script.applyCalled {
		t.Fatalf("apply script not called")
	}
	if pull.report == nil {
		t.Fatalf("report not sent")
	}
	if pull.report.Status != "Success" {
		t.Fatalf("report status = %q", pull.report.Status)
	}
	if stState.st.LastRun.Result != state.ResultOK {
		t.Fatalf("last run result = %q", stState.st.LastRun.Result)
	}
	// F8: the applied per-config checksum is recorded.
	if stState.st.Configs["web"].Checksum != "abcdef" {
		t.Fatalf("applied checksum = %q, want abcdef", stState.st.Configs["web"].Checksum)
	}
	// The report carries the DscAgent marker.
	if !reportHasKey(pull.report.AdditionalData, "DscAgent") {
		t.Fatalf("report missing DscAgent marker: %+v", pull.report.AdditionalData)
	}
	// The MOF was copied into a per-run directory that holds <target>.mof.
	if script.lastRunDir == "" {
		t.Fatalf("apply script was not handed a run directory")
	}
	if !script.runMofPresent {
		t.Fatalf("run MOF not present in run dir when apply ran")
	}
}

func TestRunNoActionSkipsApply(t *testing.T) {
	pull := &fakePuller{action: &ActionResponse{NodeStatus: "OK", Details: []ActionDetail{{ConfigurationName: "web", Status: "OK"}}}}
	e, script, stState := newTestEngine(t, pull)
	if err := e.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if script.applyCalled {
		t.Fatalf("apply should not be called when server says OK")
	}
	if pull.report == nil {
		t.Fatalf("report not sent on OK run")
	}
	if pull.report.Status != "Success" {
		t.Fatalf("report status = %q, want Success", pull.report.Status)
	}
	if stState.st.LastRun.Result != state.ResultOK {
		t.Fatalf("result = %q", stState.st.LastRun.Result)
	}
}

func TestRunPullErrorRecordsFailed(t *testing.T) {
	pull := &fakePuller{actionErr: errors.New("boom")}
	e, _, stState := newTestEngine(t, pull)
	if err := e.Run(context.Background()); err == nil {
		t.Fatalf("Run should fail on pull error")
	}
	if stState.st.LastRun.Result != state.ResultFailed {
		t.Fatalf("result = %q, want failed", stState.st.LastRun.Result)
	}
}

func TestRunApplyScriptErrorRecordsFailed(t *testing.T) {
	pull := &fakePuller{action: testActionApply(), mof: []byte("// mof")}
	e, script, stState := newTestEngine(t, pull)
	script.applyErr = errors.New("apply failed")
	if err := e.Run(context.Background()); err == nil {
		t.Fatalf("Run should fail on apply error")
	}
	if stState.st.LastRun.Result != state.ResultFailed {
		t.Fatalf("result = %q, want failed", stState.st.LastRun.Result)
	}
	if stState.st.Configs["web"].Checksum != "" {
		t.Fatalf("applied checksum advanced to %q on a failed apply", stState.st.Configs["web"].Checksum)
	}
}

// TestRunApplyFailureStatusNotReportedSuccess is the review's F3 regression: an
// apply whose script reports a non-success Status must fail the run and the
// report must say Failure, never Success.
func TestRunApplyFailureStatusNotReportedSuccess(t *testing.T) {
	pull := &fakePuller{action: testActionApply(), mof: []byte("// mof")}
	e, script, stState := newTestEngine(t, pull)
	script.applyResult = ApplyResult{Status: "Failure", Errors: []string{"resource failed"}}
	if err := e.Run(context.Background()); err == nil {
		t.Fatalf("Run should fail when the apply script reports Failure")
	}
	if stState.st.LastRun.Result != state.ResultFailed {
		t.Fatalf("result = %q, want failed", stState.st.LastRun.Result)
	}
	if pull.report == nil || pull.report.Status != "Failure" {
		t.Fatalf("report must be Failure, got %+v", pull.report)
	}
	if stState.st.Configs["web"].Checksum != "" {
		t.Fatalf("applied checksum advanced on a failed apply")
	}
}

func TestRunDownloadErrorDoesNotReachWorkDir(t *testing.T) {
	pull := &fakePuller{action: testActionApply(), mof: []byte("// mof"), contentErr: errors.New("checksum mismatch (fail closed)")}
	e, script, stState := newTestEngine(t, pull)
	if err := e.Run(context.Background()); err == nil {
		t.Fatalf("Run should fail on a download/checksum error")
	}
	if script.applyCalled {
		t.Fatalf("apply must not be called when the MOF failed verification")
	}
	if stState.st.LastRun.Result != state.ResultFailed {
		t.Fatalf("result = %q, want failed", stState.st.LastRun.Result)
	}
	if stState.st.Configs["web"].Checksum != "" {
		t.Fatalf("applied checksum advanced to %q on a failed download", stState.st.Configs["web"].Checksum)
	}
}

// --- consistency (F7) ---

func TestRunConsistencyInDesiredState(t *testing.T) {
	pull := &fakePuller{action: &ActionResponse{NodeStatus: "OK"}}
	e, script, stState := newTestEngine(t, pull)
	script.testResult = TestResult{InDesiredState: true}
	if err := e.RunConsistency(context.Background()); err != nil {
		t.Fatalf("RunConsistency: %v", err)
	}
	if script.applyCalled {
		t.Fatalf("apply must not run when the node is in the desired state")
	}
	if pull.report.Status != "Success" {
		t.Fatalf("report status = %q", pull.report.Status)
	}
	if stState.st.LastRun.Result != state.ResultOK {
		t.Fatalf("result = %q", stState.st.LastRun.Result)
	}
}

func TestRunConsistencyDriftMonitorReports(t *testing.T) {
	pull := &fakePuller{action: &ActionResponse{NodeStatus: "OK"}}
	e, script, stState := newTestEngine(t, pull)
	e.Config.Policy.ConfigurationMode = "ApplyAndMonitor"
	stState.st.Configs["web"] = state.ConfigState{Checksum: "abcdef"}
	script.testResult = TestResult{InDesiredState: false}
	if err := e.RunConsistency(context.Background()); err != nil {
		t.Fatalf("RunConsistency: %v", err)
	}
	if script.applyCalled {
		t.Fatalf("ApplyAndMonitor must not apply on drift")
	}
	if pull.report.Status != "Success" {
		t.Fatalf("report status = %q, want Success (a monitored drift is not a failed node)", pull.report.Status)
	}
	if stState.st.LastRun.Result != state.ResultDrift {
		t.Fatalf("result = %q, want drift", stState.st.LastRun.Result)
	}
}

func TestRunConsistencyAutoCorrectApplies(t *testing.T) {
	pull := &fakePuller{action: &ActionResponse{NodeStatus: "OK"}, mof: []byte("// mof")}
	e, script, stState := newTestEngine(t, pull)
	e.Config.Policy.ConfigurationMode = "ApplyAndAutoCorrect"
	stState.st.Configs["web"] = state.ConfigState{Checksum: "abcdef"}
	// The drift-correction path re-applies the currently stored MOF; place it on
	// disk so the copy step succeeds.
	dir, err := e.Work.VersionDir("web", "abcdef")
	if err != nil {
		t.Fatalf("VersionDir: %v", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	mofPath, _ := e.Work.MOFPath("web", "abcdef")
	if _, err := mofstore.WriteFile(mofPath, []byte("// mof")); err != nil {
		t.Fatalf("write mof: %v", err)
	}
	script.testResult = TestResult{InDesiredState: false}
	if err := e.RunConsistency(context.Background()); err != nil {
		t.Fatalf("RunConsistency: %v", err)
	}
	if !script.applyCalled {
		t.Fatalf("ApplyAndAutoCorrect must re-apply on drift")
	}
	if stState.st.LastRun.Result != state.ResultOK {
		t.Fatalf("result = %q, want ok", stState.st.LastRun.Result)
	}
}

func TestRunConsistencyApplyOnlySkipsCheck(t *testing.T) {
	pull := &fakePuller{action: &ActionResponse{NodeStatus: "OK"}}
	e, _, _ := newTestEngine(t, pull)
	e.Config.Policy.ConfigurationMode = "ApplyOnly"
	// The cycle runs but does nothing (a defensive no-op).
	if err := e.RunConsistency(context.Background()); err != nil {
		t.Fatalf("RunConsistency: %v", err)
	}
}

func reportHasKey(kvs []report.KeyValue, key string) bool {
	for _, kv := range kvs {
		if kv.Key == key {
			return true
		}
	}
	return false
}

// reportHas reports whether the additional data holds this key with this value.
func reportHas(kvs []report.KeyValue, key, value string) bool {
	for _, kv := range kvs {
		if kv.Key == key && kv.Value == value {
			return true
		}
	}
	return false
}

// mofInDir reports whether a directory contains exactly one .mof file (the
// <target>.mof the apply script expects). Used to verify the run directory
// handed to the script holds the MOF.
func mofInDir(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	count := 0
	for _, ent := range entries {
		if !ent.IsDir() && filepath.Ext(ent.Name()) == ".mof" {
			count++
		}
	}
	return count == 1
}
