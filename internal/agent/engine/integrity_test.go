package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/mofstore"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

func TestCheckStoredMofIntegrityOKWhenMatches(t *testing.T) {
	pull := &fakePuller{action: &ActionResponse{NodeStatus: "OK"}}
	e, _, stState := newTestEngine(t, pull)
	mof := []byte("// mof for the applied config")
	sum := sha256.Sum256(mof)
	checksum := hex.EncodeToString(sum[:])

	dir, _ := e.Work.VersionDir("web", checksum)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if _, err := writeMOFFilePath(t, e, "web", checksum, mof); err != nil {
		t.Fatalf("write mof: %v", err)
	}
	stState.st.Configs["web"] = state.ConfigState{Checksum: checksum}
	if !e.store().Intact(stState.st) {
		t.Fatalf("integrity check must pass for a matching stored MOF")
	}
}

func TestCheckStoredMofIntegrityFailsOnTamper(t *testing.T) {
	pull := &fakePuller{action: &ActionResponse{NodeStatus: "OK"}}
	e, _, stState := newTestEngine(t, pull)
	mof := []byte("// mof for the applied config")
	sum := sha256.Sum256(mof)
	checksum := hex.EncodeToString(sum[:])

	dir, _ := e.Work.VersionDir("web", checksum)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	// Tamper: write different bytes than the recorded checksum describes.
	if _, err := writeMOFFilePath(t, e, "web", checksum, []byte("// tampered")); err != nil {
		t.Fatalf("write mof: %v", err)
	}
	stState.st.Configs["web"] = state.ConfigState{Checksum: checksum}
	if e.store().Intact(stState.st) {
		t.Fatalf("integrity check must fail when the stored MOF does not match")
	}
}

func TestCheckStoredMofIntegritySkipsNonHashChecksum(t *testing.T) {
	pull := &fakePuller{action: &ActionResponse{NodeStatus: "OK"}}
	e, _, stState := newTestEngine(t, pull)
	// A non-hash checksum (test fixture) is not an integrity concern.
	stState.st.Configs["web"] = state.ConfigState{Checksum: "abcdef"}
	if !e.store().Intact(stState.st) {
		t.Fatalf("integrity check must be a no-op for a non-hash checksum")
	}
}

// writeMOFFilePath writes a MOF for configName/checksum using the layout paths.
func writeMOFFilePath(t *testing.T, e *Engine, configName, checksum string, mof []byte) (string, error) {
	t.Helper()
	mofPath, err := e.Work.MOFPath(configName, checksum)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(mofPath), 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(mofPath, mof, 0o600); err != nil {
		return "", err
	}
	return mofPath, nil
}

// TestIntegrityMismatchReDownloadsAndRestores: a tampered stored MOF is not
// trusted. On a refresh the agent re-downloads the server's authoritative MOF
// (whose checksum it records), overwrites the tampered copy and records an OK
// run (R6 rule: re-download instead of trusting the local copy).
func TestIntegrityMismatchReDownloadsAndRestores(t *testing.T) {
	pull := &fakePuller{action: &ActionResponse{NodeStatus: "OK"}}
	e, _, stState := newTestEngine(t, pull)
	mof := []byte("// mof")
	sum := sha256.Sum256(mof)
	checksum := hex.EncodeToString(sum[:])
	// The server serves the correct MOF (re-download) with its authoritative
	// checksum.
	pull.mof = mof
	pull.mofChecksum = checksum
	// Tamper the stored copy: write different bytes than the checksum records.
	if _, err := writeMOFFilePath(t, e, "web", checksum, []byte("// tampered")); err != nil {
		t.Fatalf("write mof: %v", err)
	}
	stState.st.Configs["web"] = state.ConfigState{Checksum: checksum}
	before := pull.contentCalls

	if err := e.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	// The re-download happened and the run is OK, not an integrity failure.
	if pull.contentCalls != before+1 {
		t.Fatalf("expected one re-download, got %d -> %d", before, pull.contentCalls)
	}
	if stState.st.LastRun.Result != state.ResultOK {
		t.Fatalf("last run result = %q, want ok", stState.st.LastRun.Result)
	}
	// The stored copy was restored to the correct bytes.
	path, _ := e.Work.MOFPath("web", checksum)
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read restored mof: %v", err)
	}
	if !bytes.Equal(got, mof) {
		t.Fatalf("stored MOF not restored: %q", got)
	}
	// The meta.json recorded the re-applied version.
	meta, err := e.store().ReadMeta("web", checksum)
	if err != nil {
		t.Fatalf("read meta: %v", err)
	}
	if meta.Status != mofstore.MetaStatusApplied {
		t.Fatalf("meta status = %q, want applied", meta.Status)
	}
}

// TestIntegrityRepairFailureMarksRunFailed: when a tampered stored MOF cannot be
// re-downloaded (server unreachable) the agent must not trust it: the run is
// recorded failed with mof_integrity_failure and nothing is applied from the
// tampered copy (R6).
func TestIntegrityRepairFailureMarksRunFailed(t *testing.T) {
	pull := &fakePuller{action: &ActionResponse{NodeStatus: "OK"}, contentErr: errors.New("server unreachable")}
	e, _, stState := newTestEngine(t, pull)
	mof := []byte("// mof")
	sum := sha256.Sum256(mof)
	checksum := hex.EncodeToString(sum[:])
	if _, err := writeMOFFilePath(t, e, "web", checksum, []byte("// tampered")); err != nil {
		t.Fatalf("write mof: %v", err)
	}
	stState.st.Configs["web"] = state.ConfigState{Checksum: checksum}

	if err := e.Run(context.Background()); err == nil {
		t.Fatalf("Run must fail when the stored MOF cannot be re-downloaded")
	}
	if stState.st.LastRun.Result != state.ResultFailed {
		t.Fatalf("last run result = %q, want failed", stState.st.LastRun.Result)
	}
	if stState.st.LastRun.ErrorCode != "mof_integrity_failure" {
		t.Fatalf("last run error code = %q, want mof_integrity_failure", stState.st.LastRun.ErrorCode)
	}
}

// TestVerifyRunCopyRejectsTamper: the per-run copy handed to Start-DscConfiguration
// is re-hashed before the apply; a copy that does not match the recorded checksum
// is rejected (fail closed, brief §7.4 "no gap between check and use", R6).
func TestVerifyRunCopyRejectsTamper(t *testing.T) {
	e, _, _ := newTestEngine(t, &fakePuller{action: &ActionResponse{NodeStatus: "OK"}})
	mof := []byte("// mof")
	sum := sha256.Sum256(mof)
	checksum := hex.EncodeToString(sum[:])
	runDir, _ := e.Work.RunDir(testJobID)
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	runMof, _ := e.Work.RunMOFWithinDir(runDir)
	if err := os.WriteFile(runMof, []byte("// tampered"), 0o600); err != nil {
		t.Fatalf("write run mof: %v", err)
	}
	if err := e.applier(nil).VerifyRunCopy("web", checksum, runDir); err == nil {
		t.Fatalf("verifyRunCopy must reject a tampered run copy")
	}
	// A matching copy passes.
	if err := os.WriteFile(runMof, mof, 0o600); err != nil {
		t.Fatalf("write run mof: %v", err)
	}
	if err := e.applier(nil).VerifyRunCopy("web", checksum, runDir); err != nil {
		t.Fatalf("verifyRunCopy rejected a matching copy: %v", err)
	}
}
