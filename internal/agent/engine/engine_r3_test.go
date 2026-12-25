package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// sha256Hex returns the lowercase hex SHA-256 of b.
func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestConsistencyAutoCorrectAppliesStoredConfig(t *testing.T) {
	mof := []byte("// mof a")
	cs := sha256Hex(mof)
	pull := &fakePuller{action: &ActionResponse{NodeStatus: "OK"}}
	e, script, _ := newTestEngineState(t, pull, state.State{
		Enrolled:    true,
		AgentID:     testAgentID,
		ConfigNames: []string{"a"},
		Configs:     map[string]state.ConfigState{"a": {Checksum: cs}},
	})
	e.Signer = &fakeMofSigner{} // without a signer the report has a marker (B3)
	e.Config.Policy.ConfigurationMode = "ApplyAndAutoCorrect"
	script.testResult = TestResult{InDesiredState: false}
	if _, err := writeMOFFilePath(t, e, "a", cs, mof); err != nil {
		t.Fatalf("write mof a: %v", err)
	}
	if err := e.RunConsistency(context.Background()); err != nil {
		t.Fatalf("RunConsistency: %v", err)
	}
	if script.applyCount != 1 {
		t.Fatalf("apply count = %d, want 1", script.applyCount)
	}
	if pull.report == nil || pull.report.Status != "Success" {
		t.Fatalf("report = %+v, want Success", pull.report)
	}
	// No integrity warning should be present when the stored MOF verifies.
	for _, kv := range pull.report.AdditionalData {
		if kv.Key == "DscAgentIntegrity" {
			t.Fatalf("unexpected DscAgentIntegrity marker: %+v", kv)
		}
	}
}

func TestConsistencyNoConfigsIsNoop(t *testing.T) {
	pull := &fakePuller{action: &ActionResponse{NodeStatus: "OK"}}
	e, script, _ := newTestEngineState(t, pull, state.State{
		Enrolled: true,
		AgentID:  testAgentID,
		Configs:  map[string]state.ConfigState{},
	})
	// No bound configs yet: report Success and never fail.
	if err := e.RunConsistency(context.Background()); err != nil {
		t.Fatalf("RunConsistency must not fail with no bound configs: %v", err)
	}
	if script.applyCalled {
		t.Fatalf("apply must not run when no configuration is bound")
	}
	if pull.report == nil || pull.report.Status != "Success" {
		t.Fatalf("report status = %q, want Success", pull.report.Status)
	}
}

func TestConsistencyApplyOnlyNoReport(t *testing.T) {
	pull := &fakePuller{action: &ActionResponse{NodeStatus: "OK"}}
	e, script, _ := newTestEngineState(t, pull, state.State{
		Enrolled:    true,
		AgentID:     testAgentID,
		ConfigNames: []string{"web"},
		Configs:     map[string]state.ConfigState{},
	})
	e.Config.Policy.ConfigurationMode = "ApplyOnly"
	if err := e.RunConsistency(context.Background()); err != nil {
		t.Fatalf("RunConsistency: %v", err)
	}
	if script.applyCalled {
		t.Fatalf("ApplyOnly must never apply")
	}
	if pull.report != nil {
		t.Fatalf("ApplyOnly must not send a report")
	}
}

func TestConsistencyMonitorNeverApplies(t *testing.T) {
	mof := []byte("// mof")
	cs := sha256Hex(mof)
	pull := &fakePuller{action: &ActionResponse{NodeStatus: "OK"}}
	e, script, _ := newTestEngineState(t, pull, state.State{
		Enrolled:    true,
		AgentID:     testAgentID,
		ConfigNames: []string{"web"},
		Configs:     map[string]state.ConfigState{"web": {Checksum: cs}},
	})
	e.Config.Policy.ConfigurationMode = "ApplyAndMonitor"
	script.testResult = TestResult{InDesiredState: false}
	if _, err := writeMOFFilePath(t, e, "web", cs, mof); err != nil {
		t.Fatalf("write mof: %v", err)
	}

	if err := e.RunConsistency(context.Background()); err != nil {
		t.Fatalf("RunConsistency: %v", err)
	}
	if script.applyCalled {
		t.Fatalf("ApplyAndMonitor must never apply on drift")
	}
	if pull.report == nil || pull.report.Status != "Success" {
		t.Fatalf("report status = %q, want Success (a monitored drift is not a failed node)", pull.report.Status)
	}
}
