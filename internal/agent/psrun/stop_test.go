//go:build !windows

package psrun

import (
	"context"
	"os/exec"
	"testing"
	"time"
)

// TestStopDoesNotWaitForGrandchild: a process left behind by the script keeps the
// pipe open, and a cancelled run must still return.
func TestStopDoesNotWaitForGrandchild(t *testing.T) {
	old := waitDelay
	waitDelay = 200 * time.Millisecond
	defer func() { waitDelay = old }()

	r := New(time.Minute)
	r.SetScriptDir(t.TempDir())
	r.run = func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
		return exec.CommandContext(ctx, "sh", "-c", "sleep 30; true")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, _ = r.Run(ctx, Script{Name: "report"})
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("returned after %s", d)
	}
}
