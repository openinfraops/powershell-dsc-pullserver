package dsc

import (
	"testing"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// Only a ring that is closed on purpose gives the exception: an error proves nothing (#118).
func TestHeldByRing(t *testing.T) {
	for state, want := range map[string]bool{
		store.GateStateClosed: true, store.GateStateManualWait: true, store.GateStateFrozen: true, store.GateStatePaused: true,
		store.GateStateError: false, "": false, "unknown": false,
	} {
		if got := heldByRing(store.GateDecision{Blocked: true, State: state, GroupName: "prod"}); got != want {
			t.Errorf("state %q: %v, want %v", state, got, want)
		}
	}
	if heldByRing(store.GateDecision{Blocked: false, State: store.GateStateClosed}) {
		t.Error("a decision that does not block holds the node")
	}
	if heldByRing(store.GateDecision{Blocked: true, State: store.GateStateClosed, GroupName: store.QuarantineGroupName}) {
		t.Error("the quarantine gives the exception")
	}
}
