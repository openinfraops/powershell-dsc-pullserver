package engine

import (
	"context"
	"errors"
	"testing"
	"time"
)

// idleNode is a node that applied a configuration; the server then asks nothing.
type idleNode struct {
	t      *testing.T
	e      *Engine
	pull   *fakePuller
	script *fakeScripter
	st     *fakeState
	now    time.Time
}

func newIdleNode(t *testing.T) *idleNode {
	t.Helper()
	pull := &fakePuller{action: actionGet("web"), mof: []byte("// mof")}
	e, script, st := newTestEngine(t, pull)
	n := &idleNode{t: t, e: e, pull: pull, script: script, st: st, now: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)}
	e.Now = func() time.Time { return n.now }
	entry := []string{goodEntry("2026-01-02T00:00:00Z")}
	script.applyResult = ApplyResult{Status: "Success", StatusData: entry}
	script.runStatus = RunStatus{Status: "Success", StatusData: entry}
	n.want("apply", e.Run, "Success", true)
	pull.action = actionOK("web")
	return n
}

// want runs one cycle and checks the report that the server gets.
func (n *idleNode) want(step string, run func(context.Context) error, wire string, withEntry bool) {
	n.t.Helper()
	n.now = n.now.Add(30 * time.Minute)
	n.pull.report = nil
	if err := run(context.Background()); err != nil {
		n.t.Logf("%s: %v", step, err)
	}
	r := n.pull.report
	if r == nil {
		n.t.Fatalf("%s: no report was sent", step)
	}
	if r.Status != wire || (len(r.StatusData) == 1) != withEntry {
		n.t.Fatalf("%s: status %q with %d entries, want %q with entry = %v", step, r.Status, len(r.StatusData), wire, withEntry)
	}
	if r.StatusData == nil {
		n.t.Fatalf("%s: StatusData must be [] and never null", step)
	}
}

// TestIdleRefreshSendsNoEntry: a refresh that applied nothing is not a DSC run, the
// server must not list it. Checks and applies always are.
func TestIdleRefreshSendsNoEntry(t *testing.T) {
	n := newIdleNode(t)
	for i := 0; i < 3; i++ {
		n.want("idle refresh", n.e.Run, "Success", false)
	}
	n.script.testResult = TestResult{InDesiredState: true}
	n.want("check", n.e.RunConsistency, "Success", true)
	n.want("refresh after a check", n.e.Run, "Success", false)
	n.pull.action, n.pull.mofChecksum = actionGet("web"), "123456"
	n.want("new configuration", n.e.Run, "Success", true)
	n.pull.action = actionOK("web")
	n.want("refresh after it", n.e.Run, "Success", false)
}

// TestIdleRefreshReportsAChange: the server gets the entry once when the outcome
// changes, in both directions.
func TestIdleRefreshReportsAChange(t *testing.T) {
	n := newIdleNode(t)
	ok := n.script.runStatus
	n.script.runStatus = RunStatus{Status: "Failure", Errors: []string{"boom"}, StatusData: ok.StatusData}
	n.want("the last DSC run failed", n.e.Run, "Failure", true)
	n.want("still failed", n.e.Run, "Failure", false)
	n.script.runStatus.Errors = []string{"another reason"}
	n.want("failed for another reason", n.e.Run, "Failure", true)
	n.script.runStatus = ok
	n.want("healthy again", n.e.Run, "Success", true)
	n.want("still healthy", n.e.Run, "Success", false)
}

// TestLostReportIsSentAgain: an outcome that the server may not have is not taken
// for known.
func TestLostReportIsSentAgain(t *testing.T) {
	n := newIdleNode(t)
	n.script.testResult = TestResult{InDesiredState: true}
	n.pull.reportErr = errors.New("timeout")
	n.want("check whose report is lost", n.e.RunConsistency, "Success", true)
	n.pull.reportErr = nil
	n.want("next refresh", n.e.Run, "Success", true)
	n.want("the one after", n.e.Run, "Success", false)
}

// TestIdleNodeSendsItsEntryEveryDay: a server that lost the state of the node gets
// it back, also when no consistency check runs.
func TestIdleNodeSendsItsEntryEveryDay(t *testing.T) {
	n := newIdleNode(t)
	n.e.Config.Policy.ConfigurationMode = "ApplyOnly"
	n.now = n.now.Add(23 * time.Hour)
	n.want("before a day", n.e.Run, "Success", false)
	n.want("after a day", n.e.Run, "Success", true)
	n.want("then", n.e.Run, "Success", false)
	n.now = n.now.Add(-48 * time.Hour)
	n.want("clock moved back", n.e.Run, "Success", true)
}

// TestSeveralConfigurationsReportedOnce: the refusal is not repeated while nothing
// else was reported.
func TestSeveralConfigurationsReportedOnce(t *testing.T) {
	n := newIdleNode(t)
	n.pull.action = &ActionResponse{NodeStatus: "GetConfiguration", Details: []ActionDetail{
		{ConfigurationName: "web", Status: "GetConfiguration"}, {ConfigurationName: "db", Status: "GetConfiguration"},
	}}
	n.want("two configurations", n.e.Run, "Failure", true)
	n.want("still two", n.e.Run, "Failure", false)
	// The check still covers the configuration that is applied: the outcome changes.
	n.script.testResult = TestResult{InDesiredState: true}
	n.want("check", n.e.RunConsistency, "Success", true)
	n.want("refresh after the check", n.e.Run, "Failure", true)
}
