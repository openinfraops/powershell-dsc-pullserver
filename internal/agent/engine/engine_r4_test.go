package engine

import (
	"context"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/dscpm"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// TestRunServerRefusedSetsErrorCode drives a refresh cycle whose GetDscAction is
// refused by the server (a 4xx, e.g. a trashed or pending-reregistration node).
// The agent must treat a non-2xx as "no change, retry next cycle": the run is
// failed with the error code server_refused and no local state is rewritten (R4).
func TestRunServerRefusedSetsErrorCode(t *testing.T) {
	pull := &fakePuller{}
	pull.actionErr = dscpm.NewHTTPError("getdscaction", 403)
	e, _, stState := newTestEngine(t, pull)

	if err := e.Run(context.Background()); err == nil {
		t.Fatalf("Run must error on a server-refused pull")
	}
	if stState.st.LastRun.Result != state.ResultFailed {
		t.Fatalf("last run result = %q, want failed", stState.st.LastRun.Result)
	}
	if stState.st.LastRun.ErrorCode != "server_refused" {
		t.Fatalf("last run error code = %q, want server_refused", stState.st.LastRun.ErrorCode)
	}
	// The bound names must not be rewritten by a refused pull.
	if len(stState.st.ConfigNames) != 1 || stState.st.ConfigNames[0] != "web" {
		t.Fatalf("ConfigNames must be unchanged by a refused pull: %v", stState.st.ConfigNames)
	}
}
