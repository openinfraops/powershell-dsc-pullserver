package engine

import (
	"context"
	"errors"
	"testing"
)

// TestStartConfigurationAppliesUnchangedMof: the applied configuration is run
// again, from the store, even when the server is not reachable.
func TestStartConfigurationAppliesUnchangedMof(t *testing.T) {
	n := newRebootNode(t, "ApplyAndMonitor")
	n.asks(false)
	n.refresh()
	n.want("apply", 1, 0, false)
	down := errors.New("server unreachable")
	n.pull.contentErr, n.pull.reportErr = down, down
	if err := n.e.StartConfiguration(context.Background()); err != nil {
		t.Fatalf("start: %v", err)
	}
	n.want("start", 2, 0, false)
}

// TestStartConfigurationWaitsForPendingReboot: nothing is applied twice before
// the reboot it asked for.
func TestStartConfigurationWaitsForPendingReboot(t *testing.T) {
	n := newRebootNode(t, "ApplyAndMonitor")
	n.refresh()
	n.want("apply", 1, 1, true)
	if err := n.e.StartConfiguration(context.Background()); !errors.Is(err, errRebootPending) {
		t.Fatalf("err = %v, want reboot pending", err)
	}
	n.want("start", 1, 1, true)
}
