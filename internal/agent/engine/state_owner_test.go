package engine

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/lcm"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// commandDuringRun changes the state from another store while the engine is waiting
// for the server, as a command typed by an administrator does.
type commandDuringRun struct {
	*fakePuller
	change func()
}

func (c *commandDuringRun) GetDscAction(ctx context.Context, id string, st []ClientStatus) (*ActionResponse, error) {
	c.change()
	return c.fakePuller.GetDscAction(ctx, id, st)
}

// TestEngineDoesNotOverwriteLCMPrevious: a `lcm neutralise`, `lcm restore` or `enroll`
// made during a run is still there afterwards, next to what the run wrote.
func TestEngineDoesNotOverwriteLCMPrevious(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	pull := &commandDuringRun{fakePuller: &fakePuller{action: actionGet("web"), mof: []byte("// mof")}}
	e, _, _ := newTestEngine(t, pull.fakePuller)
	e.Pull = pull
	e.State = state.NewStore(path)
	cli := state.NewStore(path)
	if err := cli.Update(func(s *state.State) error { s.Enrolled, s.AgentID = true, testAgentID; return nil }); err != nil {
		t.Fatal(err)
	}
	pull.change = func() {
		if err := cli.Update(func(s *state.State) error {
			s.LCMPrevious = &lcm.Settings{RefreshMode: "Pull", ConfigurationMode: "ApplyAndMonitor"}
			s.LCMStatus, s.AgentID = state.LCMNeutral, otherAgentID
			return nil
		}); err != nil {
			t.Error(err)
		}
	}
	if err := e.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	st, err := cli.Load()
	if err != nil {
		t.Fatal(err)
	}
	if st.LCMPrevious == nil || st.LCMStatus != state.LCMNeutral || st.AgentID != otherAgentID {
		t.Fatalf("the change made during the run is lost: previous = %+v, status = %q, agent = %q", st.LCMPrevious, st.LCMStatus, st.AgentID)
	}
	if st.Configs["web"].Checksum != "abcdef" || len(st.Runs) != 1 {
		t.Fatalf("the run was not saved: %+v, %d runs", st.Configs, len(st.Runs))
	}
}
