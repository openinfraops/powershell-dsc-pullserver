package engine

import (
	"context"
	"errors"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/dscpm"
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

// TestStartConfigurationRefusedIsNotANodeFailure: the server holds the
// configuration back (ring, tag, approval). Nothing was tried, so the report must
// not count the node as failed: that would freeze its ring.
func TestStartConfigurationRefusedIsNotANodeFailure(t *testing.T) {
	pull := &fakePuller{contentErr: dscpm.NewHTTPError("configurationcontent", 403)}
	e, script, st := newTestEngine(t, pull)
	st.st.ConfigNames = []string{"web"}
	script.reportErr = errors.New("No status information available")
	if err := e.StartConfiguration(context.Background()); err == nil {
		t.Fatal("the administrator must see the refusal")
	}
	if st.st.LastRun.ErrorCode != "server_refused" || script.applyCount != 0 {
		t.Fatalf("code = %q, applies = %d", st.st.LastRun.ErrorCode, script.applyCount)
	}
	if pull.report == nil || pull.report.Status != "Success" || len(pull.report.StatusData) != 0 {
		t.Fatalf("report = %+v, want Success without entry", pull.report)
	}
}
