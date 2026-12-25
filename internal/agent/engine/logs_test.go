package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/logx"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// TestNoMOFContentInLogs: the content of a MOF is in no log line, no event and no report,
// whether the apply succeeds, fails, or the stored copy was altered.
func TestNoMOFContentInLogs(t *testing.T) {
	const marker = "SECRET-MARKER"
	mof := []byte(`instance of MSFT_FileDirectoryConfiguration { Contents = "` + marker + `"; };`)
	sum := mofChecksum(mof)
	for name, prepare := range map[string]func(*Engine, *fakePuller, *fakeScripter, *fakeState){
		"applied":        func(*Engine, *fakePuller, *fakeScripter, *fakeState) {},
		"apply fails":    func(_ *Engine, _ *fakePuller, s *fakeScripter, _ *fakeState) { s.applyErr = errors.New("refused") },
		"wrong checksum": func(_ *Engine, p *fakePuller, _ *fakeScripter, _ *fakeState) { p.contentErr = errors.New("checksum") },
		"altered copy": func(e *Engine, _ *fakePuller, _ *fakeScripter, st *fakeState) {
			if _, err := writeMOFFilePath(t, e, "web", sum, append([]byte("// altered\n"), mof...)); err != nil {
				t.Fatal(err)
			}
			st.st.Configs["web"] = state.ConfigState{Checksum: sum}
		},
	} {
		t.Run(name, func(t *testing.T) {
			var log bytes.Buffer
			sink := &eventSink{}
			pull := &fakePuller{action: testActionApply(), mof: mof, mofChecksum: sum}
			e, script, st := newTestEngine(t, pull)
			e.Log, e.Signer = logx.New(&log, logx.LevelDebug, sink), &fakeMofSigner{}
			prepare(e, pull, script, st)
			_ = e.Run(context.Background())
			_ = e.RunConsistency(context.Background()) // the error is not the subject here
			if log.Len() == 0 || pull.report == nil {
				t.Fatal("nothing was logged or reported: the test proves nothing")
			}
			rep, err := json.Marshal(pull.report)
			if err != nil {
				t.Fatal(err)
			}
			saved, err := json.Marshal(st.st)
			if err != nil {
				t.Fatal(err)
			}
			for where, text := range map[string]string{
				"log": log.String(), "events": strings.Join(sink.msgs, "\n"), "report": string(rep), "state": string(saved),
			} {
				if strings.Contains(text, marker) {
					t.Errorf("the content of the MOF is in the %s: %s", where, text)
				}
			}
		})
	}
}

// TestEventEmittedOnApplyFailure: a failed apply is event 1201, at error level.
func TestEventEmittedOnApplyFailure(t *testing.T) {
	sink := &eventSink{}
	e, script, _ := newTestEngine(t, &fakePuller{action: testActionApply(), mof: []byte("// mof")})
	e.Log, e.Signer = logx.New(nil, logx.LevelInfo, sink), &fakeMofSigner{}
	script.applyErr = errors.New("the drift, the reboot and the applied configuration") // wording must not matter
	_ = e.Run(context.Background())
	i := slices.Index(sink.ids, logx.EventApplyFailed)
	if i < 0 || sink.levels[i] != logx.LevelError {
		t.Fatalf("events = %v at %v, want 1201 at error level", sink.ids, sink.levels)
	}
}
