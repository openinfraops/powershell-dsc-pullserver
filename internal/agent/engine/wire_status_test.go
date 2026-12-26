package engine

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/dscpm"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/report"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// goodEntry is an entry as the scripts return it, with a resource that changed.
func goodEntry(start string) string {
	return `{"MetaData":"Author: a; Name: App;","Status":"x","StartDate":"` + start + `","RebootRequested":"False",` +
		`"ResourcesInDesiredState":[{"ResourceId":"[File]A","InDesiredState":true,"StateChanged":true}],"ResourcesNotInDesiredState":[]}`
}

// sentEntry returns the entry of the report that was sent.
func sentEntry(t *testing.T, pull *fakePuller) map[string]any {
	t.Helper()
	if pull.report == nil {
		t.Fatal("no report was sent")
	}
	if len(pull.report.StatusData) != 1 {
		t.Fatalf("StatusData = %v, want one entry", pull.report.StatusData)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(pull.report.StatusData[0]), &m); err != nil {
		t.Fatalf("entry is not a JSON object: %v", err)
	}
	if _, ok := m["MetaData"]; !ok {
		t.Fatalf("entry without MetaData: %v", m)
	}
	return m
}

func resourceCount(m map[string]any) int {
	in, _ := m["ResourcesInDesiredState"].([]any)
	out, _ := m["ResourcesNotInDesiredState"].([]any)
	return len(in) + len(out)
}

// wireCase is one row of the tables of F2 and F3.
type wireCase struct {
	name        string
	mode        string // configuration mode; empty = ApplyAndMonitor
	consistency bool
	action      *ActionResponse
	applied     bool // a configuration (checksum abcdef) is recorded as applied
	storeMOF    bool
	checkedAt   time.Time
	contentErr  error
	apply       ApplyResult
	run         RunStatus
	test        TestResult
	testErr     error

	wire, result, code string
	applies            int
	runErr             error
	history            bool   // the report has the warning of an unreadable history
	checksum           string // CurrentChecksum; "-" = StatusData is []
	resources          int
}

func wireCases() []wireCase {
	started := "2026-01-02T00:00:00Z"
	after := time.Date(2026, 1, 2, 1, 0, 0, 0, time.UTC)
	failedRun := RunStatus{Status: "Failure", Errors: []string{"boom"}, StatusData: []string{goodEntry(started)}}
	okRun := RunStatus{Status: "Success", StatusData: []string{goodEntry(started)}}
	drift := TestResult{
		ResourcesInDesiredState:    []Resource{{"ResourceId": "[File]A"}},
		ResourcesNotInDesiredState: []Resource{{"ResourceId": "[File]B"}},
	}
	auto := "ApplyAndAutoCorrect"
	good := ApplyResult{Status: "Success", StatusData: []string{goodEntry(started)}}
	return []wireCase{
		{name: "applied", action: actionGet("web"), apply: good, wire: "Success", result: "ok", applies: 1, checksum: "abcdef", resources: 1},
		{name: "apply failed", action: actionGet("web"), apply: ApplyResult{Status: "Failure", Errors: []string{"x"}, StatusData: good.StatusData}, wire: "Failure", result: "failed", code: "apply_failed", applies: 1, checksum: "abcdef", resources: 1},
		{name: "apply without entry", action: actionGet("web"), apply: ApplyResult{Status: "Success"}, wire: "Success", result: "ok", applies: 1, checksum: "abcdef"},
		{name: "unknown apply status", action: actionGet("web"), apply: ApplyResult{Status: "InDesiredState"}, wire: "Failure", result: "failed", code: "apply_failed", applies: 1, checksum: "abcdef"},
		{name: "malformed entry", action: actionGet("web"), apply: ApplyResult{Status: "Success", StatusData: []string{"[1]"}}, wire: "Failure", result: "failed", code: "malformed_status", applies: 1, checksum: "abcdef"},
		{name: "idle, healthy", action: actionOK("web"), applied: true, run: okRun, wire: "Success", result: "ok", checksum: "abcdef"},
		{name: "idle, nothing ever applied", action: actionOK("web"), run: RunStatus{Status: "Success"}, wire: "Success", result: "ok", checksum: "-"},
		{name: "idle, nothing ever applied, old failure of the LCM", action: actionOK("web"), run: failedRun, wire: "Success", result: "ok", checksum: "-"},
		{name: "idle, last run failed", action: actionOK("web"), applied: true, run: failedRun, wire: "Failure", result: "failed", code: "last_run_failed", checksum: "abcdef"},
		{name: "idle, last run failed then a check passed", action: actionOK("web"), applied: true, checkedAt: after, run: failedRun, wire: "Success", result: "ok", checksum: "abcdef"},
		{name: "idle, nothing ever applied, history empty or unreadable", action: actionOK("web"), runErr: errors.New("No status information available"), wire: "Success", result: "ok", checksum: "-"},
		{name: "idle, history unreadable", action: actionOK("web"), applied: true, runErr: errors.New("LCM failed to deserialize"), wire: "Success", result: "ok", checksum: "abcdef", history: true},
		{name: "applied, history unreadable", action: actionGet("web"), apply: ApplyResult{Status: "Success", StatusData: good.StatusData, Warnings: []string{"LCM failed to deserialize"}}, wire: "Success", result: "ok", applies: 1, checksum: "abcdef", resources: 1, history: true},
		{name: "download refused, nothing ever applied", action: actionGet("web"), contentErr: dscpm.NewHTTPError("configurationcontent", 403), runErr: errors.New("No status information available"), wire: "Success", result: "failed", code: "server_refused", checksum: "-"},
		{name: "download refused", action: actionGet("web"), applied: true, contentErr: dscpm.NewHTTPError("configurationcontent", 403), run: okRun, wire: "Success", result: "failed", code: "server_refused", checksum: "abcdef"},
		{name: "check passed", consistency: true, applied: true, test: TestResult{InDesiredState: true, ResourcesInDesiredState: drift.ResourcesInDesiredState}, wire: "Success", result: "ok", checksum: "abcdef", resources: 1},
		{name: "monitored drift", consistency: true, applied: true, test: drift, wire: "Success", result: "drift", checksum: "abcdef", resources: 2},
		{name: "drift corrected", mode: auto, consistency: true, applied: true, storeMOF: true, test: drift, apply: good, wire: "Success", result: "ok", applies: 1, checksum: "abcdef", resources: 1},
		{name: "correction failed", mode: auto, consistency: true, applied: true, storeMOF: true, test: drift, apply: ApplyResult{Status: "Failure"}, wire: "Failure", result: "failed", code: "apply_failed", applies: 1, checksum: "abcdef"},
		{name: "stored MOF missing", mode: auto, consistency: true, applied: true, test: drift, wire: "Failure", result: "drift", code: "mof_integrity_failure", checksum: "abcdef", resources: 2},
		{name: "check could not run", mode: auto, consistency: true, applied: true, storeMOF: true, testErr: errors.New("busy"), wire: "Failure", result: "failed", code: "check_failed", checksum: "abcdef"},
		{name: "check, nothing ever applied", consistency: true, wire: "Success", result: "ok", checksum: "-"},
	}
}

// TestWireStatusIsOnlySuccessOrFailure covers every row of the tables of F2 and F3.
func TestWireStatusIsOnlySuccessOrFailure(t *testing.T) {
	for _, c := range wireCases() {
		t.Run(c.name, func(t *testing.T) { runWireCase(t, c) })
	}
}

func runWireCase(t *testing.T, c wireCase) {
	pull := &fakePuller{action: c.action, mof: []byte("// mof"), contentErr: c.contentErr}
	e, script, st := newTestEngine(t, pull)
	if c.mode != "" {
		e.Config.Policy.ConfigurationMode = c.mode
	}
	if c.applied {
		st.st.Configs["web"] = state.ConfigState{Checksum: "abcdef", CheckedAt: c.checkedAt}
	}
	if c.storeMOF {
		if _, err := writeMOFFilePath(t, e, "web", "abcdef", []byte("// mof")); err != nil {
			t.Fatal(err)
		}
	}
	script.applyResult, script.runStatus, script.testResult, script.testErr = c.apply, c.run, c.test, c.testErr
	script.reportErr = c.runErr
	run := e.Run
	if c.consistency {
		run = e.RunConsistency
	}
	err := run(context.Background())
	if (err != nil) != (c.result == "failed") {
		t.Fatalf("error = %v with local result %q", err, c.result)
	}
	if pull.report == nil {
		t.Fatal("no report was sent")
	}
	if pull.report.Status != c.wire {
		t.Fatalf("wire status = %q, want %q", pull.report.Status, c.wire)
	}
	if st.st.LastRun.Result != c.result || st.st.LastRun.ErrorCode != c.code {
		t.Fatalf("local = %q/%q, want %q/%q", st.st.LastRun.Result, st.st.LastRun.ErrorCode, c.result, c.code)
	}
	if got := reportHas(pull.report.AdditionalData, report.MarkerWarning, report.WarnHistory); got != c.history {
		t.Fatalf("history warning = %v, want %v", got, c.history)
	}
	if script.applyCount != c.applies {
		t.Fatalf("applies = %d, want %d", script.applyCount, c.applies)
	}
	if c.checksum == "-" {
		raw, _ := json.Marshal(pull.report)
		if !strings.Contains(string(raw), `"StatusData":[]`) {
			t.Fatalf("StatusData must be []: %s", raw)
		}
		return
	}
	m := sentEntry(t, pull)
	if m["CurrentChecksum"] != c.checksum || m["Status"] != c.wire {
		t.Fatalf("entry checksum/status = %v/%v, want %q/%q", m["CurrentChecksum"], m["Status"], c.checksum, c.wire)
	}
	if got := resourceCount(m); got != c.resources {
		t.Fatalf("entry has %d resources, want %d", got, c.resources)
	}
}

// TestReportErrorsAreEscaped: script text in Errors has no control character and
// is capped.
func TestReportErrorsAreEscaped(t *testing.T) {
	pull := &fakePuller{action: actionGet("web"), mof: []byte("// mof")}
	e, script, _ := newTestEngine(t, pull)
	script.applyResult = ApplyResult{Status: "Failure", Errors: []string{"a\r\nb" + strings.Repeat("x", 2000)}}
	_ = e.Run(context.Background())
	for _, msg := range pull.report.Errors {
		if strings.ContainsAny(msg, "\r\n") || len(msg) > 512 {
			t.Fatalf("not escaped: %d bytes, %q", len(msg), msg[:10])
		}
	}
	if len(pull.report.Errors) == 0 {
		t.Fatal("the report has no error")
	}
}
