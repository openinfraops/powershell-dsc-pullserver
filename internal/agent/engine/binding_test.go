package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/logx"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// switchNode is a node that applied "a"; the server has the MOF of "b" for it.
type switchNode struct {
	*signedNode
	sumA, sumB string
	log        bytes.Buffer
}

func newSwitchNode(t *testing.T) *switchNode {
	t.Helper()
	n := &switchNode{signedNode: newSignedNode(t, ""), sumB: mofChecksum([]byte("// mof b"))}
	n.sumA = n.sum
	if _, err := writeMOFFilePath(t, n.e, "a", n.sumA, []byte("// mof")); err != nil {
		t.Fatal(err)
	}
	n.st.st.ConfigNames = []string{"a"}
	n.st.st.Configs = map[string]state.ConfigState{"a": {Checksum: n.sumA}}
	n.pull.mof, n.pull.mofChecksum, n.pull.action = []byte("// mof b"), n.sumB, actionGet("b")
	n.e.Signer = &fakeMofSigner{}
	st := n.st.st.Configs["a"]
	st.Signature = fakeSig("a", n.sumA, testAgentID)
	n.st.st.Configs["a"] = st
	n.e.Log = logx.New(&n.log, logx.LevelInfo, n.sink)
	n.e.Config.Policy.ConfigurationMode = "ApplyAndAutoCorrect"
	return n
}

func (n *switchNode) follows(t *testing.T, name, checksum string) {
	t.Helper()
	if got := n.st.st; len(got.ConfigNames) != 1 || got.ConfigNames[0] != name || got.Configs[name].Checksum != checksum {
		t.Fatalf("state = %v %+v, want %s %s", got.ConfigNames, got.Configs, name, checksum)
	}
}

// TestFailedSwitchKeepsTheFormerConfiguration: until the new configuration is applied,
// drift is corrected against the former one, and each refresh tries again.
func TestFailedSwitchKeepsTheFormerConfiguration(t *testing.T) {
	for name, fail := range map[string]func(*switchNode, error){
		"download": func(n *switchNode, err error) { n.pull.contentErr = err },
		"apply":    func(n *switchNode, err error) { n.script.applyErr = err },
	} {
		t.Run(name, func(t *testing.T) {
			n := newSwitchNode(t)
			fail(n, errors.New("broken"))
			if err := n.e.Run(context.Background()); err == nil || n.pull.report.Status != "Failure" {
				t.Fatalf("Run: %v, wire = %q, want a failure", err, n.pull.report.Status)
			}
			n.follows(t, "a", n.sumA)

			fail(n, nil)
			n.script.testResult = TestResult{InDesiredState: false}
			before := n.script.applyCount
			if err := n.e.RunConsistency(context.Background()); err != nil || n.script.applyCount != before+1 {
				t.Fatalf("drift: %v, applies = %d", err, n.script.applyCount-before)
			}
			n.follows(t, "a", n.sumA)

			if err := n.e.Run(context.Background()); err != nil {
				t.Fatalf("second try: %v", err)
			}
			if len(n.pull.sentStatuses) != 1 || n.pull.sentStatuses[0].Checksum != n.sumA || n.pull.sentStatuses[0].ConfigurationName != "" {
				t.Fatalf("sent = %+v, want the checksum of a without a name", n.pull.sentStatuses)
			}
			n.follows(t, "b", n.sumB)
			if len(n.st.st.Configs) != 1 {
				t.Fatalf("configs = %+v, want only b", n.st.st.Configs)
			}
		})
	}
}

// TestOKForAnotherNameChangesNothing: the answer to a node in maintenance or behind a
// closed gate has the new name, but it does not ask for anything.
func TestOKForAnotherNameChangesNothing(t *testing.T) {
	n := newSwitchNode(t)
	n.pull.action = actionOK("b")
	if err := n.e.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	n.follows(t, "a", n.sumA)
	if n.pull.contentCalls != 0 || n.script.applyCount != 0 {
		t.Fatalf("downloads = %d, applies = %d, want none", n.pull.contentCalls, n.script.applyCount)
	}
}

// TestAlteredFormerMOFIsNotRepairedDuringASwitch: it is reported, not applied again.
func TestAlteredFormerMOFIsNotRepairedDuringASwitch(t *testing.T) {
	n := newSwitchNode(t)
	if _, err := writeMOFFilePath(t, n.e, "a", n.sumA, []byte("// altered")); err != nil {
		t.Fatal(err)
	}
	if err := n.e.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	n.follows(t, "b", n.sumB)
	if n.script.applyCount != 1 {
		t.Fatalf("applies = %d, want 1", n.script.applyCount)
	}
	wantIntegrity(t, n.pull.report, "mof_integrity_failure:a")
}

// TestSwitchSurvivesAReboot: the new configuration fails but asks for a reboot; the
// resume applies it and only then the node follows it.
func TestSwitchSurvivesAReboot(t *testing.T) {
	n := newRebootNode(t, "ApplyAndMonitor")
	n.refresh()
	former := n.st.st.Configs["web"]
	n.st.st.ConfigNames = []string{"a"}
	n.st.st.Configs = map[string]state.ConfigState{"a": {Checksum: mofChecksum([]byte("// a"))}, "web": {LastFailedChecksum: former.Checksum, RebootCount: 1, RebootChecksum: former.Checksum}}
	n.m.reboot()
	n.asks(false)
	if err := n.e.ResumeAfterReboot(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := n.st.st; n.script.applyCount != 2 || len(st.ConfigNames) != 1 || st.ConfigNames[0] != "web" || len(st.Configs) != 1 {
		t.Fatalf("applies = %d, state = %v %+v", n.script.applyCount, st.ConfigNames, st.Configs)
	}
}

// TestExecutionTrace: each execution leaves its start and its result, with the name and
// the checksum, in the log file and in the Windows event.
func TestExecutionTrace(t *testing.T) {
	n := newSwitchNode(t)
	run := func(f func(context.Context) error) (events, lines []string) {
		n.sink.ids, n.sink.levels, n.sink.msgs = nil, nil, nil
		n.log.Reset()
		_ = f(context.Background())
		for i, id := range n.sink.ids {
			if id == logx.EventApplyStarted || id == logx.EventApplied || id == logx.EventApplyFailed {
				events = append(events, n.sink.msgs[i])
			}
		}
		for _, l := range strings.Split(n.log.String(), "\n") {
			if strings.Contains(l, `"event_id":120`) && strings.Contains(l, `"component":"apply"`) {
				lines = append(lines, l)
			}
		}
		return events, lines
	}
	check := func(step, end, name, checksum, reason, former string, events, lines []string) {
		t.Helper()
		if len(events) != 2 || len(lines) != 2 {
			t.Fatalf("%s: events = %q, lines = %q, want a start and an end", step, events, lines)
		}
		for i, title := range []string{"configuration execution started", end} {
			if !strings.HasPrefix(events[i], title+"\r\nconfig_name: "+name+"\r\nchecksum: "+checksum+"\r\njob_id: ") ||
				!strings.Contains(events[i], "\r\nreason: "+reason) || strings.Contains(events[i], "previous_checksum: "+n.sumA) != (former != "") {
				t.Errorf("%s: event = %q", step, events[i])
			}
			var rec map[string]any
			if err := json.Unmarshal([]byte(lines[i]), &rec); err != nil {
				t.Fatal(err)
			}
			if rec["config_name"] != name || rec["checksum"] != checksum || rec["job_id"] == "" || rec["message"] != title {
				t.Errorf("%s: line = %s", step, lines[i])
			}
		}
	}
	n.script.applyErr = errors.New("SECRET-TEXT")
	events, lines := run(n.e.Run)
	check("failed switch", "apply failed", "b", n.sumB, "server", "a", events, lines)
	if strings.Contains(strings.Join(events, ""), "SECRET-TEXT") {
		t.Error("the error text is in the event, which every user can read")
	}
	n.script.applyErr = nil
	events, lines = run(n.e.Run)
	check("switch", "configuration applied", "b", n.sumB, "server", "a", events, lines)
	n.script.testResult = TestResult{InDesiredState: false}
	events, lines = run(n.e.RunConsistency)
	check("drift", "configuration applied", "b", n.sumB, "drift", "", events, lines)
	for _, r := range n.st.st.Runs[len(n.st.st.Runs)-2:] {
		if r.ConfigName != "b" || r.Checksum != n.sumB {
			t.Errorf("history = %+v, want b and its checksum", r)
		}
	}
	// A download that fails executed nothing: no start.
	n.pull.contentErr, n.pull.action = errors.New("down"), actionGet("b")
	if events, _ = run(n.e.Run); len(events) != 1 || !strings.HasPrefix(events[0], "apply failed\r\nconfig_name: b\r\n") {
		t.Errorf("failed download: events = %q", events)
	}
}
