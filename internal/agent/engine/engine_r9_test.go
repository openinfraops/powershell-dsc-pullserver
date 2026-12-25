package engine

import (
	"context"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// TestApplyRecordsSignature: with a signer configured, a successful apply stores
// a signature over the canonical payload in state (brief §7.4, R9).
func TestApplyRecordsSignature(t *testing.T) {
	mof := []byte("// mof")
	sum := mofChecksum(mof)
	pull := &fakePuller{action: testActionApply(), mof: mof, mofChecksum: sum}
	e, _, stState := newTestEngine(t, pull)
	e.Signer = &fakeMofSigner{}
	if err := e.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got, want := stState.st.Configs["web"].Signature, fakeSig("web", sum, testAgentID); got != want {
		t.Fatalf("signature = %q, want %q", got, want)
	}
}

// TestApplyRecordsNoSignatureWithoutSigner: with no signer the state does not
// record a signature (the engine degrades to the hash-only integrity check).
func TestApplyRecordsNoSignatureWithoutSigner(t *testing.T) {
	pull := &fakePuller{action: testActionApply(), mof: []byte("// mof")}
	e, _, stState := newTestEngine(t, pull)
	if err := e.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if sig := stState.st.Configs["web"].Signature; sig != "" {
		t.Fatalf("no signer must not record a signature, got %q", sig)
	}
}

// TestStoredMofIntegritySignatureMismatchFlags: a state file whose stored
// signature does not verify for the recorded checksum is treated as an integrity
// failure (a substituted state file, R9), even when the MOF hash matches.
func TestStoredMofIntegritySignatureMismatchFlags(t *testing.T) {
	pull := &fakePuller{action: &ActionResponse{NodeStatus: "OK"}}
	e, _, stState := newTestEngine(t, pull)
	e.Signer = &fakeMofSigner{}
	mof := []byte("// mof")
	checksum := mofChecksum(mof)
	if _, err := writeMOFFilePath(t, e, "web", checksum, mof); err != nil {
		t.Fatalf("write mof: %v", err)
	}
	// The MOF bytes are intact, but the state records a bad signature.
	stState.st.Configs["web"] = state.ConfigState{Checksum: checksum, Signature: "bogus"}
	if names := e.store().Verify(stState.st); len(names) != 1 || names[0].Name != "web" {
		t.Fatalf("storedIntegrityFailures = %v, want [web]", names)
	}
}

// TestStoredMofIntegritySignatureValidPasses: a valid signature over the intact
// MOF checksum is not an integrity failure.
func TestStoredMofIntegritySignatureValidPasses(t *testing.T) {
	pull := &fakePuller{action: &ActionResponse{NodeStatus: "OK"}}
	e, _, stState := newTestEngine(t, pull)
	e.Signer = &fakeMofSigner{}
	mof := []byte("// mof")
	checksum := mofChecksum(mof)
	if _, err := writeMOFFilePath(t, e, "web", checksum, mof); err != nil {
		t.Fatalf("write mof: %v", err)
	}
	stState.st.Configs["web"] = state.ConfigState{Checksum: checksum, Signature: fakeSig("web", checksum, testAgentID)}
	if names := e.store().Verify(stState.st); len(names) != 0 {
		t.Fatalf("storedIntegrityFailures = %v, want none", names)
	}
}

// TestStoredMofIntegrityNoSignerIsNotTrusted: without a signer a recorded signature
// cannot be checked, so the stored MOF is not trusted (fail closed). It replaces
// TestStoredMofIntegrityNoSignerSkipsSignature, which wanted the opposite.
func TestStoredMofIntegrityNoSignerIsNotTrusted(t *testing.T) {
	pull := &fakePuller{action: &ActionResponse{NodeStatus: "OK"}}
	e, _, stState := newTestEngine(t, pull)
	mof := []byte("// mof")
	checksum := mofChecksum(mof)
	if _, err := writeMOFFilePath(t, e, "web", checksum, mof); err != nil {
		t.Fatalf("write mof: %v", err)
	}
	stState.st.Configs["web"] = state.ConfigState{Checksum: checksum, Signature: "bogus"}
	got := e.store().Verify(stState.st)
	if len(got) != 1 || got[0].Marker() != "signature_unverifiable:web" {
		t.Fatalf("Verify = %v, want signature_unverifiable:web", got)
	}
}

// TestSignatureMismatchRepairsAndResigns: a signature mismatch (a substituted
// state file) triggers the R6 re-download repair; the repair re-applies, re-signs
// the authoritative checksum and records a valid signature, and the run is ok.
func TestSignatureMismatchRepairsAndResigns(t *testing.T) {
	pull := &fakePuller{action: &ActionResponse{NodeStatus: "OK"},
		mof: []byte("// mof"), mofChecksum: mofChecksum([]byte("// mof"))}
	e, _, stState := newTestEngine(t, pull)
	e.Signer = &fakeMofSigner{}
	checksum := mofChecksum([]byte("// mof"))
	if _, err := writeMOFFilePath(t, e, "web", checksum, []byte("// mof")); err != nil {
		t.Fatalf("write mof: %v", err)
	}
	stState.st.Configs["web"] = state.ConfigState{Checksum: checksum, Signature: "bogus"}
	before := pull.contentCalls

	if err := e.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if pull.contentCalls != before+1 {
		t.Fatalf("expected a re-download repair, got %d -> %d", before, pull.contentCalls)
	}
	if stState.st.LastRun.Result != state.ResultOK {
		t.Fatalf("last run result = %q, want ok", stState.st.LastRun.Result)
	}
	if got := stState.st.Configs["web"].Signature; got != fakeSig("web", checksum, testAgentID) {
		t.Fatalf("signature after repair = %q, want %q", got, fakeSig("web", checksum, testAgentID))
	}
}
