package engine

import (
	"context"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/mofstore"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// TestWriteMofWritesMetaApplied: after a successful apply, the stored MOF's
// meta.json exists with the downloaded checksum/algorithm/size/server host and
// is marked applied with the run's job id (brief §7.4, R5).
func TestWriteMofWritesMetaApplied(t *testing.T) {
	pull := &fakePuller{action: testActionApply(), mof: []byte("// mof")}
	e, _, stState := newTestEngine(t, pull)
	if err := e.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	checksum := stState.st.Configs["web"].Checksum
	if checksum != "abcdef" {
		t.Fatalf("applied checksum = %q, want abcdef", checksum)
	}
	meta, err := e.store().ReadMeta("web", checksum)
	if err != nil {
		t.Fatalf("read meta: %v", err)
	}
	if meta.Checksum != checksum {
		t.Fatalf("meta checksum = %q, want %q", meta.Checksum, checksum)
	}
	if meta.Algorithm != mofstore.MetaAlgorithm {
		t.Fatalf("meta algorithm = %q, want %q", meta.Algorithm, mofstore.MetaAlgorithm)
	}
	if meta.Size != int64(len("// mof")) {
		t.Fatalf("meta size = %d, want %d", meta.Size, len("// mof"))
	}
	if meta.ServerHost != "pull.example.com" {
		t.Fatalf("meta server host = %q, want pull.example.com", meta.ServerHost)
	}
	if meta.Status != mofstore.MetaStatusApplied {
		t.Fatalf("meta status = %q, want applied", meta.Status)
	}
	if meta.JobID != testJobID {
		t.Fatalf("meta job id = %q, want %q", meta.JobID, testJobID)
	}
	if meta.DownloadedAt.IsZero() {
		t.Fatalf("meta download time is zero")
	}
}

// TestMetaMarkedFailedOnApplyFailure: when the apply script reports a
// non-success status the run fails and the downloaded version's meta.json is
// marked failed with an escaped error (R5).
func TestMetaMarkedFailedOnApplyFailure(t *testing.T) {
	pull := &fakePuller{action: testActionApply(), mof: []byte("// mof")}
	e, script, _ := newTestEngine(t, pull)
	script.applyResult = ApplyResult{Status: "Failed"}
	if err := e.Run(context.Background()); err == nil {
		t.Fatalf("Run must fail when apply reports a non-success status")
	}
	meta, err := e.store().ReadMeta("web", "abcdef")
	if err != nil {
		t.Fatalf("read meta: %v", err)
	}
	if meta.Status != mofstore.MetaStatusFailed {
		t.Fatalf("meta status = %q, want failed", meta.Status)
	}
	if meta.Error == "" {
		t.Fatalf("a failed version must record an escaped error")
	}
}

// TestMetaMarkedSupersededWhenNewVersionApplied: applying a newer version marks
// the previously-applied version's meta.json superseded, while the new version
// is recorded as applied (R5).
func TestMetaMarkedSupersededWhenNewVersionApplied(t *testing.T) {
	pull := &fakePuller{action: testActionApply(), mof: []byte("// mof v2"), mofChecksum: "beef01"}
	e, _, stState := newTestEngine(t, pull)
	// Seed the previously-applied version on disk and in state.
	if err := e.store().Save("web", "aaaaaa", []byte("// mof v1")); err != nil {
		t.Fatalf("write v1: %v", err)
	}
	e.store().MarkApplied("web", "aaaaaa", testJobID)
	stState.st.Configs["web"] = state.ConfigState{Checksum: "aaaaaa"}

	if err := e.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if stState.st.Configs["web"].Checksum != "beef01" {
		t.Fatalf("applied checksum = %q, want beef01", stState.st.Configs["web"].Checksum)
	}
	v1, err := e.store().ReadMeta("web", "aaaaaa")
	if err != nil {
		t.Fatalf("read v1 meta: %v", err)
	}
	if v1.Status != mofstore.MetaStatusSuperseded {
		t.Fatalf("v1 meta status = %q, want superseded", v1.Status)
	}
	v2, err := e.store().ReadMeta("web", "beef01")
	if err != nil {
		t.Fatalf("read v2 meta: %v", err)
	}
	if v2.Status != mofstore.MetaStatusApplied {
		t.Fatalf("v2 meta status = %q, want applied", v2.Status)
	}
}

// TestReadMofMetaMissingIsError: reading a nonexistent meta record returns an
// error (the per-version audit record must exist for an applied version).
func TestReadMofMetaMissingIsError(t *testing.T) {
	e, _, _ := newTestEngine(t, &fakePuller{action: &ActionResponse{NodeStatus: "OK"}})
	if _, err := e.store().ReadMeta("web", "deadbeef"); err == nil {
		t.Fatalf("reading a missing meta must return an error")
	}
}
