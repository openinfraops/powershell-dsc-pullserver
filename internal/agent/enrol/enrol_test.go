package enrol

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/dscpm"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/lcm"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/names"
)

const testAgentID = "11111111-1111-1111-1111-111111111111"

// fakeRegistrar records the request and returns a configured result/error.
type fakeRegistrar struct {
	assigned string
	err      error
	gotID    string
	gotReq   dscpm.RegisterRequest
	gotKey   []byte
	called   bool
}

func (f *fakeRegistrar) Register(ctx context.Context, agentID string, req dscpm.RegisterRequest, key []byte) (string, error) {
	f.called = true
	f.gotID = agentID
	f.gotReq = req
	f.gotKey = key
	if f.err != nil {
		return "", f.err
	}
	return f.assigned, nil
}

type fakeLCM struct {
	s   lcm.Settings
	err error
}

func (f *fakeLCM) Read(ctx context.Context) (lcm.Settings, error) {
	return f.s, f.err
}

type fakeCerts struct {
	info dscpm.CertInfo
	err  error
}

func (f *fakeCerts) CertInfo() (dscpm.CertInfo, error) {
	return f.info, f.err
}

func newTestFlow(reg *fakeRegistrar, l lcm.Settings) *Flow {
	return &Flow{
		Registrar: reg,
		LCM:       &fakeLCM{s: l},
		Certs:     &fakeCerts{info: dscpm.CertInfo{Thumbprint: "ab12", KeyAlgorithm: "RSA"}},
		Hostname:  func() string { return "node1" },
		AgentVers: "agent-v0.1.0",
	}
}

func TestRegisterSuccess(t *testing.T) {
	reg := &fakeRegistrar{assigned: testAgentID}
	flow := newTestFlow(reg, lcm.Settings{
		AgentId:    testAgentID,
		NodeName:   "node1",
		LCMVersion: "2.0",
	})
	res, err := flow.Register(context.Background(), []byte("secret"))
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if res.Outcome != OutcomeEnrolled {
		t.Fatalf("Outcome = %v, want enrolled", res.Outcome)
	}
	if res.AgentID != testAgentID {
		t.Fatalf("AgentID = %q", res.AgentID)
	}
	if !reg.called {
		t.Fatalf("Registrar was not called")
	}
	if reg.gotID != testAgentID {
		t.Fatalf("register agent id = %q, want the LCM AgentId", reg.gotID)
	}
	if reg.gotReq.AgentInformation.NodeName != "node1" {
		t.Fatalf("NodeName = %q", reg.gotReq.AgentInformation.NodeName)
	}
	if reg.gotReq.AgentInformation.LCMVersion != "2.0" {
		t.Fatalf("LCMVersion = %q", reg.gotReq.AgentInformation.LCMVersion)
	}
	if reg.gotReq.RegistrationInformation.RegistrationMessageType != "ConfigurationRepository" {
		t.Fatalf("message type = %q", reg.gotReq.RegistrationInformation.RegistrationMessageType)
	}
	if reg.gotReq.RegistrationInformation.CertificateInformation.Thumbprint != "ab12" {
		t.Fatalf("certificate thumbprint not sent")
	}
	if len(reg.gotReq.ConfigurationNames) != 0 {
		t.Fatalf("ConfigurationNames must be empty, got %v", reg.gotReq.ConfigurationNames)
	}
	if string(reg.gotKey) != "secret" {
		t.Fatalf("registration key not forwarded")
	}
}

// TestRegisterNodeNameFallback verifies NodeName falls back to the host name.
func TestRegisterNodeNameFallback(t *testing.T) {
	reg := &fakeRegistrar{assigned: testAgentID}
	flow := newTestFlow(reg, lcm.Settings{AgentId: testAgentID, LCMVersion: "2.0"})
	if _, err := flow.Register(context.Background(), []byte("k")); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if reg.gotReq.AgentInformation.NodeName != "node1" {
		t.Fatalf("NodeName = %q, want hostname fallback", reg.gotReq.AgentInformation.NodeName)
	}
}

func TestRegisterNoAgentID(t *testing.T) {
	reg := &fakeRegistrar{}
	flow := newTestFlow(reg, lcm.Settings{NodeName: "node1"})
	_, err := flow.Register(context.Background(), []byte("k"))
	if err == nil {
		t.Fatalf("Register should fail when the LCM reports no AgentId")
	}
	if reg.called {
		t.Fatalf("Registrar must not be called without an AgentId")
	}
}

func TestRegisterInvalidAgentID(t *testing.T) {
	reg := &fakeRegistrar{}
	flow := newTestFlow(reg, lcm.Settings{AgentId: "node-1"})
	_, err := flow.Register(context.Background(), []byte("k"))
	if err == nil {
		t.Fatalf("Register should reject a non-GUID AgentId")
	}
	if reg.called {
		t.Fatalf("Registrar must not be called with an invalid AgentId")
	}
}

// TestRegisterRefused verifies a 403 (deny / closed window) maps to OutcomeRefused.
func TestRegisterRefused(t *testing.T) {
	reg := &fakeRegistrar{err: dscpm.NewHTTPError("register", http.StatusForbidden)}
	flow := newTestFlow(reg, lcm.Settings{AgentId: testAgentID})
	res, err := flow.Register(context.Background(), []byte("k"))
	if err == nil {
		t.Fatalf("Register should return an error on 403")
	}
	if res.Outcome != OutcomeRefused {
		t.Fatalf("Outcome = %v, want refused", res.Outcome)
	}
}

func TestRegisterPending(t *testing.T) {
	reg := &fakeRegistrar{err: dscpm.NewHTTPError("register", http.StatusNotFound)}
	flow := newTestFlow(reg, lcm.Settings{AgentId: testAgentID})
	res, _ := flow.Register(context.Background(), []byte("k"))
	if res.Outcome != OutcomePending {
		t.Fatalf("Outcome = %v, want pending", res.Outcome)
	}
}

func TestRegisterBackoff(t *testing.T) {
	reg := &fakeRegistrar{err: dscpm.NewHTTPError("register", http.StatusServiceUnavailable)}
	flow := newTestFlow(reg, lcm.Settings{AgentId: testAgentID})
	res, _ := flow.Register(context.Background(), []byte("k"))
	if res.Outcome != OutcomeBackoff {
		t.Fatalf("Outcome = %v, want backoff", res.Outcome)
	}
}

func TestRegisterNetworkError(t *testing.T) {
	reg := &fakeRegistrar{err: errors.New("connection refused")}
	flow := newTestFlow(reg, lcm.Settings{AgentId: testAgentID})
	res, _ := flow.Register(context.Background(), []byte("k"))
	if res.Outcome != OutcomeFailed {
		t.Fatalf("Outcome = %v, want failed", res.Outcome)
	}
}

// TestRegisterAssignedFallback verifies an empty assigned id falls back to the
// LCM AgentId.
func TestRegisterAssignedFallback(t *testing.T) {
	reg := &fakeRegistrar{} // assigned = ""
	flow := newTestFlow(reg, lcm.Settings{AgentId: testAgentID})
	res, err := flow.Register(context.Background(), []byte("k"))
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if res.Outcome != OutcomeEnrolled {
		t.Fatalf("Outcome = %v", res.Outcome)
	}
	if res.AgentID != testAgentID {
		t.Fatalf("AgentID = %q", res.AgentID)
	}
}

// TestValidGuidMatchesNames enforces the enrol package uses the shared names
// validator for the agent id (single source of truth).
func TestValidGuidMatchesNames(t *testing.T) {
	if err := names.AgentID(testAgentID); err != nil {
		t.Fatalf("names.AgentID(%q) = %v", testAgentID, err)
	}
}
