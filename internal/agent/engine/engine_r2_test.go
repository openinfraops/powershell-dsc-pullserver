package engine

import (
	"context"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

func TestStatusGetConfigurationApplies(t *testing.T) {
	pull := &fakePuller{action: actionGet("web"), mof: []byte("// mof")}
	e, script, _ := newTestEngineState(t, pull, state.State{
		Enrolled: true,
		AgentID:  testAgentID,
		Configs:  map[string]state.ConfigState{},
	})
	if err := e.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !script.applyCalled {
		t.Fatalf("GetConfiguration must trigger an apply")
	}
}

func TestStatusOKDoesNotApply(t *testing.T) {
	pull := &fakePuller{action: actionOK("web")}
	e, script, _ := newTestEngineState(t, pull, state.State{
		Enrolled: true,
		AgentID:  testAgentID,
		Configs:  map[string]state.ConfigState{},
	})
	if err := e.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if script.applyCalled {
		t.Fatalf("OK must never trigger an apply")
	}
	if pull.contentCalls != 0 {
		t.Fatalf("content calls = %d, want 0 on OK", pull.contentCalls)
	}
}

func TestUnknownStatusDoesNotApply(t *testing.T) {
	pull := &fakePuller{
		action: &ActionResponse{
			NodeStatus: "Apply",
			Details:    []ActionDetail{{ConfigurationName: "web", Status: "Bogus"}},
		},
		mof: []byte("// mof"),
	}
	e, script, _ := newTestEngineState(t, pull, state.State{
		Enrolled: true,
		AgentID:  testAgentID,
		Configs:  map[string]state.ConfigState{},
	})
	if err := e.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if script.applyCalled {
		t.Fatalf("an unknown status must never trigger an apply")
	}
	if pull.contentCalls != 0 {
		t.Fatalf("content calls = %d, want 0 for an unknown status", pull.contentCalls)
	}
	// Nothing was applied on a healthy node: the wire status is Success (F3).
	if pull.report == nil || pull.report.Status != "Success" {
		t.Fatalf("report status = %q, want Success", pull.report.Status)
	}
}

func TestUnknownStatusAddsWarningMarker(t *testing.T) {
	pull := &fakePuller{
		action: &ActionResponse{
			NodeStatus: "Apply",
			Details:    []ActionDetail{{ConfigurationName: "web", Status: "Bogus"}},
		},
		mof: []byte("// mof"),
	}
	e, _, _ := newTestEngineState(t, pull, state.State{
		Enrolled: true,
		AgentID:  testAgentID,
		Configs:  map[string]state.ConfigState{},
	})
	if err := e.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if pull.report == nil || !reportHasKey(pull.report.AdditionalData, "DscAgentWarning") {
		t.Fatalf("report must carry a DscAgentWarning marker, got %+v", pull.report)
	}
	for _, kv := range pull.report.AdditionalData {
		if kv.Key == "DscAgentWarning" && kv.Value != "unknown-action-status" {
			t.Fatalf("DscAgentWarning value = %q, want unknown-action-status", kv.Value)
		}
	}
}
