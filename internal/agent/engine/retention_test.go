package engine

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// writeVersion creates a version directory configs\<name>\<checksum> with the
// given mtime, so the prune ordering is deterministic.
func writeVersion(t *testing.T, cfgDir, checksum string, mtime time.Time) {
	t.Helper()
	dir := filepath.Join(cfgDir, checksum)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	if err := os.Chtimes(dir, mtime, mtime); err != nil {
		t.Fatalf("chtimes %s: %v", dir, err)
	}
}

func versionDirs(t *testing.T, cfgDir string) []string {
	t.Helper()
	entries, err := os.ReadDir(cfgDir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			out = append(out, e.Name())
		}
	}
	return out
}

func TestPruneConfigVersionsKeepsAppliedAndNewest(t *testing.T) {
	pull := &fakePuller{action: &ActionResponse{NodeStatus: "OK"}}
	e, _, _ := newTestEngine(t, pull)
	e.Config.MofRetention = 3

	cfgDir, err := e.Work.ConfigDir("web")
	if err != nil {
		t.Fatalf("ConfigDir: %v", err)
	}
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	// Five versions, oldest first. The applied one is "keep-me" (newest).
	writeVersion(t, cfgDir, "oldest", base)
	writeVersion(t, cfgDir, "old", base.Add(time.Hour))
	writeVersion(t, cfgDir, "mid", base.Add(2*time.Hour))
	writeVersion(t, cfgDir, "new", base.Add(3*time.Hour))
	writeVersion(t, cfgDir, "keep-me", base.Add(4*time.Hour))

	e.store().Prune("web", "keep-me")

	remaining := versionDirs(t, cfgDir)
	if len(remaining) != 3 {
		t.Fatalf("remaining = %v, want 3", remaining)
	}
	// The applied version and the two newest others are kept.
	for _, want := range []string{"keep-me", "new", "mid"} {
		found := false
		for _, r := range remaining {
			if r == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected %q to be retained, have %v", want, remaining)
		}
	}
	// The two oldest are pruned.
	for _, gone := range []string{"oldest", "old"} {
		for _, r := range remaining {
			if r == gone {
				t.Fatalf("expected %q to be pruned, have %v", gone, remaining)
			}
		}
	}
}

func TestPruneConfigVersionsNeverRemovesApplied(t *testing.T) {
	pull := &fakePuller{action: &ActionResponse{NodeStatus: "OK"}}
	e, _, _ := newTestEngine(t, pull)
	// retention=1 but the applied checksum is the oldest: it must still survive.
	e.Config.MofRetention = 1

	cfgDir, _ := e.Work.ConfigDir("web")
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	writeVersion(t, cfgDir, "applied-old", base)
	writeVersion(t, cfgDir, "temp", base.Add(time.Hour))
	writeVersion(t, cfgDir, "temp2", base.Add(2*time.Hour))

	e.store().Prune("web", "applied-old")

	remaining := versionDirs(t, cfgDir)
	if len(remaining) != 1 {
		t.Fatalf("remaining = %v, want 1", remaining)
	}
	if remaining[0] != "applied-old" {
		t.Fatalf("applied version was pruned: %v", remaining)
	}
}

func TestApplyTriggersRetention(t *testing.T) {
	pull := &fakePuller{action: testActionApply(), mof: []byte("// mof")}
	e, _, stState := newTestEngine(t, pull)
	e.Config.MofRetention = 2
	cfgDir, _ := e.Work.ConfigDir("web")
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	writeVersion(t, cfgDir, "oldv", base)
	writeVersion(t, cfgDir, "midv", base.Add(time.Hour))
	// The apply downloads a fresh version (checksum abcdef) and should leave
	// only the applied version + one other.
	stState.st.Configs["web"] = state.ConfigState{Checksum: "oldv"} // will be superseded by abcdef on apply

	if err := e.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if stState.st.Configs["web"].Checksum != "abcdef" {
		t.Fatalf("applied checksum = %q", stState.st.Configs["web"].Checksum)
	}
	remaining := versionDirs(t, cfgDir)
	if len(remaining) > 2 {
		t.Fatalf("retention = 2 but %d versions remain: %v", len(remaining), remaining)
	}
	// The applied version must be present.
	found := false
	for _, r := range remaining {
		if r == "abcdef" {
			found = true
		}
	}
	if !found {
		t.Fatalf("applied version abcdef not retained: %v", remaining)
	}
}
