package engine

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/logx"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/mofstore"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/report"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// eventSink keeps the events that reach the Windows event log.
type eventSink struct {
	ids    []logx.EventID
	levels []logx.Level
	msgs   []string
}

func (s *eventSink) Log(id uint32, level logx.Level, msg string) {
	s.ids, s.levels, s.msgs = append(s.ids, logx.EventID(id)), append(s.levels, level), append(s.msgs, msg)
}

// rsaSigner is a real signer with a new key: one machine.
func rsaSigner(t *testing.T) mofstore.MofSigner {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "node"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return mofstore.NewMofSigner(key, cert)
}

func signPayload(t *testing.T, s mofstore.MofSigner, name, checksum, agentID string) string {
	t.Helper()
	payload, err := mofstore.MofSignaturePayload(name, checksum, agentID)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := s.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func integrityMarkers(rep *report.WireReport) []string {
	var out []string
	if rep != nil {
		for _, kv := range rep.AdditionalData {
			if kv.Key == "DscAgentIntegrity" {
				out = append(out, kv.Value)
			}
		}
	}
	return out
}

func wantIntegrity(t *testing.T, rep *report.WireReport, want ...string) {
	t.Helper()
	if got := integrityMarkers(rep); !slices.Equal(got, want) {
		t.Fatalf("DscAgentIntegrity markers = %q, want %q", got, want)
	}
}

// signedNode is a node on which "web" was applied: stored MOF, recorded checksum and
// the given signature. The server has the same MOF.
type signedNode struct {
	e      *Engine
	pull   *fakePuller
	script *fakeScripter
	st     *fakeState
	sink   *eventSink
	sum    string
}

func newSignedNode(t *testing.T, signature string) *signedNode {
	t.Helper()
	mof := []byte("// mof")
	n := &signedNode{sum: mofChecksum(mof), sink: &eventSink{}}
	n.pull = &fakePuller{action: &ActionResponse{NodeStatus: "OK"}, mof: mof, mofChecksum: n.sum}
	n.e, n.script, n.st = newTestEngine(t, n.pull)
	n.e.Log = logx.New(nil, logx.LevelInfo, n.sink)
	if _, err := writeMOFFilePath(t, n.e, "web", n.sum, mof); err != nil {
		t.Fatal(err)
	}
	n.st.st.Configs["web"] = state.ConfigState{Checksum: n.sum, Signature: signature}
	return n
}

// TestStateFromOtherMachineRejected: a state file and its stored MOFs copied from
// another machine. Nothing from these files is applied, the repair downloads again.
func TestStateFromOtherMachineRejected(t *testing.T) {
	machine1, machine2 := rsaSigner(t), rsaSigner(t)
	n := newSignedNode(t, "")
	sig := signPayload(t, machine1, "web", n.sum, testAgentID)
	n.st.st.Configs["web"] = state.ConfigState{Checksum: n.sum, Signature: sig}
	n.st.st.AgentID, n.e.AgentID, n.e.Signer = otherAgentID, otherAgentID, machine2

	// Every configuration of the file is rejected.
	two := cloneState(n.st.st)
	two.ConfigNames = []string{"web", "db"}
	two.Configs["db"] = state.ConfigState{Checksum: n.sum, Signature: signPayload(t, machine1, "db", n.sum, testAgentID)}
	if f := n.e.store().Verify(two); len(f) != 2 {
		t.Fatalf("Verify = %v, want both configurations", f)
	}

	// Drift correction does not use the stored MOF.
	n.e.Config.Policy.ConfigurationMode = "ApplyAndAutoCorrect"
	n.script.testResult = TestResult{InDesiredState: false}
	if err := n.e.RunConsistency(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n.script.applyCount != 0 {
		t.Fatal("the stored MOF of the other machine was applied")
	}
	wantIntegrity(t, n.pull.report, "signature_invalid:web")

	// The refresh downloads, applies and signs for this machine.
	if err := n.e.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n.pull.contentCalls != 1 || n.script.applyCount != 1 {
		t.Fatalf("downloads = %d, applies = %d, want 1 and 1", n.pull.contentCalls, n.script.applyCount)
	}
	wantIntegrity(t, n.pull.report, "signature_invalid:web")
	if f := n.e.store().Verify(n.st.st); len(f) != 0 {
		t.Fatalf("the repaired state does not verify: %v", f)
	}
}

// TestOldFormatSignatureIsRejectedAndRepaired: a signature over the bare checksum is not
// accepted; the repair replaces it, reports it once, and the next cycle is clean.
func TestOldFormatSignatureIsRejectedAndRepaired(t *testing.T) {
	signer := rsaSigner(t)
	n := newSignedNode(t, "")
	old, err := signer.Sign([]byte(n.sum))
	if err != nil {
		t.Fatal(err)
	}
	n.st.st.Configs["web"] = state.ConfigState{Checksum: n.sum, Signature: old}
	n.e.Signer = signer
	if err := n.e.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	wantIntegrity(t, n.pull.report, "signature_invalid:web")
	if n.pull.report.Status != report.StatusSuccess {
		t.Fatalf("status = %q, want Success after the repair", n.pull.report.Status)
	}
	if !slices.Contains(n.sink.ids, logx.EventIntegrity) {
		t.Fatalf("events = %v, want 1700", n.sink.ids)
	}
	if got, want := n.st.st.Configs["web"].Signature, signPayload(t, signer, "web", n.sum, testAgentID); got != want {
		t.Fatal("the signature was not replaced by one in the new format")
	}
	if err := n.e.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	wantIntegrity(t, n.pull.report)
}

// TestSignerUnavailableMarksReport: one marker and one warning (1501) in each run
// without a signer, in a refresh and in a consistency run.
func TestSignerUnavailableMarksReport(t *testing.T) {
	n := newSignedNode(t, "")
	n.pull.action = actionOK("web")
	n.script.testResult = TestResult{InDesiredState: true}
	for name, run := range map[string]func(context.Context) error{"refresh": n.e.Run, "consistency": n.e.RunConsistency} {
		n.sink.ids, n.pull.report = nil, nil
		if err := run(context.Background()); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		wantIntegrity(t, n.pull.report, "signer_unavailable")
		if len(n.sink.ids) != 1 || n.sink.ids[0] != logx.EventCertProblem {
			t.Fatalf("%s: events = %v, want one 1501", name, n.sink.ids)
		}
	}
}

// TestSignedStateWithoutSignerDoesNotApplyStoredMOF: a lost signer must not turn the
// signature off. Drift is not corrected from the stored file; an unreachable server
// changes nothing.
func TestSignedStateWithoutSignerDoesNotApplyStoredMOF(t *testing.T) {
	n := newSignedNode(t, fakeSig("web", mofChecksum([]byte("// mof")), testAgentID))
	n.e.Config.Policy.ConfigurationMode = "ApplyAndAutoCorrect"
	n.script.testResult = TestResult{InDesiredState: false}
	if err := n.e.RunConsistency(context.Background()); err != nil {
		t.Fatal(err)
	}
	wantIntegrity(t, n.pull.report, "signature_unverifiable:web", "signer_unavailable")
	n.pull.contentErr = errors.New("server unreachable")
	_ = n.e.Run(context.Background())
	if n.script.applyCount != 0 {
		t.Fatal("a stored MOF that cannot be verified was applied")
	}
	wantIntegrity(t, n.pull.report, "signature_unverifiable:web", "signer_unavailable")
}

// TestResumeRefusesUntrustedMOF: the run after a reboot has the same rule.
func TestResumeRefusesUntrustedMOF(t *testing.T) {
	n := newRebootNode(t, "ApplyAndMonitor")
	n.refresh()
	n.m.reboot()
	n.asks(false)
	cs := n.st.st.Configs["web"]
	cs.Checksum, cs.Signature = n.st.st.Reboot.Checksum, "copied"
	n.st.st.Configs["web"] = cs
	_ = n.e.ResumeAfterReboot(context.Background())
	if n.script.applyCount != 1 {
		t.Fatalf("applies = %d, want 1: the resume used a MOF that cannot be verified", n.script.applyCount)
	}
}

// TestEmptyAgentIDRecordsNoSignature: no payload, no signature, and the report says so.
func TestEmptyAgentIDRecordsNoSignature(t *testing.T) {
	n := newSignedNode(t, "")
	n.st.st.AgentID, n.st.st.Configs = "", map[string]state.ConfigState{}
	signer := &fakeMofSigner{}
	n.e.Signer, n.pull.action = signer, testActionApply()
	if err := n.e.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n.script.applyCount != 1 {
		t.Fatalf("applies = %d, want 1", n.script.applyCount)
	}
	if sig := n.st.st.Configs["web"].Signature; sig != "" || signer.calls != 0 {
		t.Fatalf("signature = %q after %d calls, want none", sig, signer.calls)
	}
	wantIntegrity(t, n.pull.report, "signer_unavailable")
	if !slices.Contains(n.sink.ids, logx.EventCertProblem) {
		t.Fatalf("events = %v, want 1501", n.sink.ids)
	}
}
