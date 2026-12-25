package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/paths"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// newTestEngineState builds an engine on a caller-supplied state, so multi-
// configuration scenarios can be set up directly (R1).
func newTestEngineState(t *testing.T, pull *fakePuller, st state.State) (*Engine, *fakeScripter, *fakeState) {
	t.Helper()
	script := &fakeScripter{}
	if st.Configs == nil {
		st.Configs = map[string]state.ConfigState{}
	}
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

// actionGet returns a GetDscAction response that wants the named configurations
// applied (Status GetConfiguration, as a fresh/unchanged node receives).
func actionGet(names ...string) *ActionResponse {
	details := make([]ActionDetail, 0, len(names))
	for _, n := range names {
		details = append(details, ActionDetail{ConfigurationName: n, Status: "GetConfiguration"})
	}
	return &ActionResponse{NodeStatus: "Apply", Details: details}
}

// actionOK returns a GetDscAction response that says every named configuration
// is already correct (Status OK).
func actionOK(names ...string) *ActionResponse {
	details := make([]ActionDetail, 0, len(names))
	for _, n := range names {
		details = append(details, ActionDetail{ConfigurationName: n, Status: "OK"})
	}
	return &ActionResponse{NodeStatus: "OK", Details: details}
}

// fresh is an enrolled node that has never been bound.
func fresh() state.State {
	return state.State{Enrolled: true, AgentID: testAgentID, Configs: map[string]state.ConfigState{}}
}

func TestFirstCycleLearnsNameFromServer(t *testing.T) {
	pull := &fakePuller{action: actionGet("a"), mof: []byte("// mof"), mofByConfig: map[string]string{"a": "aa11"}}
	e, _, st := newTestEngineState(t, pull, fresh())
	if err := e.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(st.st.ConfigNames) != 1 || st.st.ConfigNames[0] != "a" || st.st.Configs["a"].Checksum != "aa11" {
		t.Fatalf("state = %v %+v, want a -> aa11", st.st.ConfigNames, st.st.Configs)
	}
}

// TestSecondCycleSendsChecksum: the second cycle sends the checksum of the applied
// configuration without its name, so that the server answers for the one bound now, and nothing is downloaded when the server says OK.
func TestSecondCycleSendsChecksum(t *testing.T) {
	pull := &fakePuller{
		actionQueue: []*ActionResponse{actionGet("a"), actionOK("a")},
		mof:         []byte("// mof"),
		mofByConfig: map[string]string{"a": "aa11"},
	}
	e, script, _ := newTestEngineState(t, pull, fresh())
	for i := 1; i <= 2; i++ {
		if err := e.Run(context.Background()); err != nil {
			t.Fatalf("Run#%d: %v", i, err)
		}
	}
	want := ClientStatus{Checksum: "aa11", ChecksumAlgorithm: "SHA-256"}
	if len(pull.sentStatuses) != 1 || pull.sentStatuses[0] != want {
		t.Fatalf("sent statuses = %+v, want %+v", pull.sentStatuses, want)
	}
	if pull.contentCalls != 1 || script.applyCount != 1 {
		t.Fatalf("downloads = %d, applies = %d, want 1 and 1", pull.contentCalls, script.applyCount)
	}
}

func TestFailedApplyKeepsPreviousChecksum(t *testing.T) {
	st0 := fresh()
	st0.ConfigNames = []string{"a"}
	st0.Configs["a"] = state.ConfigState{Checksum: "cc33"}
	pull := &fakePuller{action: actionGet("a"), mof: []byte("// mof"), mofByConfig: map[string]string{"a": "aa11"}}
	e, script, st := newTestEngineState(t, pull, st0)
	script.applyErr = errors.New("apply a failed")
	if err := e.Run(context.Background()); err == nil {
		t.Fatalf("Run must fail when the configuration failed to apply")
	}
	got := st.st.Configs["a"]
	if got.Checksum != "cc33" || got.LastFailedChecksum != "aa11" || got.LastError == "" {
		t.Fatalf("config a = %+v, want the old checksum and the recorded failure", got)
	}
	if st.st.LastRun.Result != state.ResultFailed || pull.report.Status != "Failure" {
		t.Fatalf("result = %q, wire = %q", st.st.LastRun.Result, pull.report.Status)
	}
}

// TestServerReplacesTheConfig: when the server binds another configuration, the
// state of the former one is dropped.
func TestServerReplacesTheConfig(t *testing.T) {
	pull := &fakePuller{
		actionQueue: []*ActionResponse{actionGet("a"), actionGet("b")},
		mof:         []byte("// mof"),
		mofByConfig: map[string]string{"a": "aa11", "b": "bb22"},
	}
	e, _, st := newTestEngineState(t, pull, fresh())
	for i := 1; i <= 2; i++ {
		if err := e.Run(context.Background()); err != nil {
			t.Fatalf("Run#%d: %v", i, err)
		}
	}
	if _, ok := st.st.Configs["a"]; ok || len(st.st.ConfigNames) != 1 || st.st.Configs["b"].Checksum != "bb22" {
		t.Fatalf("state = %v %+v, want only b", st.st.ConfigNames, st.st.Configs)
	}
}

// TestSeveralConfigurationsRefused: nothing is applied or repaired, the state stays
// as it was, the report says why, consistency runs go on, and the node comes back to
// normal when the server returns one configuration again (F10).
func TestSeveralConfigurationsRefused(t *testing.T) {
	mof := []byte("// mof a")
	cs := sha256Hex(mof)
	st0 := fresh()
	st0.ConfigNames = []string{"a"}
	st0.Configs["a"] = state.ConfigState{Checksum: cs}
	pull := &fakePuller{actionQueue: []*ActionResponse{actionGet("a", "b"), actionOK("a", "b"), actionOK("a", "a")}, mof: mof, mofChecksum: cs}
	e, script, st := newTestEngineState(t, pull, st0)
	// An altered stored MOF: even a repair must not happen.
	if _, err := writeMOFFilePath(t, e, "a", cs, []byte("// altered")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"GetConfiguration", "OK"} {
		if err := e.Run(context.Background()); err == nil {
			t.Fatalf("%s: Run must fail", name)
		}
		if pull.contentCalls != 0 || script.applyCount != 0 {
			t.Fatalf("%s: downloads = %d, applies = %d, want none", name, pull.contentCalls, script.applyCount)
		}
		if len(st.st.ConfigNames) != 1 || st.st.Configs["a"].Checksum != cs {
			t.Fatalf("%s: the state changed: %v %+v", name, st.st.ConfigNames, st.st.Configs)
		}
		if pull.report.Status != "Failure" || st.st.LastRun.ErrorCode != "multiple_configurations" {
			t.Fatalf("%s: wire = %q, code = %q", name, pull.report.Status, st.st.LastRun.ErrorCode)
		}
		if !reportHas(pull.report.AdditionalData, "DscAgentWarning", "multiple-configurations-unsupported") {
			t.Fatalf("%s: no marker: %+v", name, pull.report.AdditionalData)
		}
	}
	script.testResult = TestResult{InDesiredState: true}
	if err := e.RunConsistency(context.Background()); err != nil || pull.report.Status != "Success" {
		t.Fatalf("consistency run: %v, wire = %q", err, pull.report.Status)
	}
	// One name again (listed twice): back to normal, the altered MOF is repaired.
	if err := e.Run(context.Background()); err != nil || pull.report.Status != "Success" || script.applyCount != 1 {
		t.Fatalf("one configuration again: err = %v, wire = %q, applies = %d", err, pull.report.Status, script.applyCount)
	}
}

func TestInvalidConfigNameFromServerChangesNothing(t *testing.T) {
	pull := &fakePuller{
		action: &ActionResponse{
			NodeStatus: "Apply",
			Details:    []ActionDetail{{ConfigurationName: "CON", Status: "GetConfiguration"}},
		},
		mof: []byte("// mof"),
	}
	e, _, stState := newTestEngineState(t, pull, state.State{
		Enrolled:    true,
		AgentID:     testAgentID,
		ConfigNames: []string{"x"},
		Configs:     map[string]state.ConfigState{"x": {Checksum: "aa11"}},
	})
	if err := e.Run(context.Background()); err == nil {
		t.Fatalf("Run must fail on an invalid configuration name from the server")
	}
	if pull.contentCalls != 0 {
		t.Fatalf("ConfigurationContent must never be called for an invalid name")
	}
	if len(stState.st.ConfigNames) != 1 || stState.st.ConfigNames[0] != "x" {
		t.Fatalf("config names changed to %v, want [x]", stState.st.ConfigNames)
	}
	if stState.st.Configs["x"].Checksum != "aa11" {
		t.Fatalf("config x checksum changed to %q", stState.st.Configs["x"].Checksum)
	}
}

func TestReapplyCurrentRemovesEveryRunDir(t *testing.T) {
	pull := &fakePuller{action: &ActionResponse{NodeStatus: "OK"}}
	e, script, _ := newTestEngineState(t, pull, state.State{
		Enrolled:    true,
		AgentID:     testAgentID,
		ConfigNames: []string{"a"},
		Configs:     map[string]state.ConfigState{"a": {Checksum: "aa11"}},
	})
	e.Config.Policy.ConfigurationMode = "ApplyAndAutoCorrect"
	script.testResult = TestResult{InDesiredState: false}

	// Place the stored MOF so the drift path can copy it.
	if _, err := writeMOFFilePath(t, e, "a", "aa11", []byte("// mof a")); err != nil {
		t.Fatalf("write mof a: %v", err)
	}
	if err := e.RunConsistency(context.Background()); err != nil {
		t.Fatalf("RunConsistency: %v", err)
	}

	runParent := filepath.Join(e.Work.Root(), "run")
	entries, err := os.ReadDir(runParent)
	if err != nil {
		if os.IsNotExist(err) {
			return
		}
		t.Fatalf("read run dir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("run directories leaked: %v", entries)
	}
}
