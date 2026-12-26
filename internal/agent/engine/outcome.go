package engine

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/apply"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/logx"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/mofstore"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/report"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// What a run means, for the server and for the local state, and its report.

// outcome is what a run means: for the server (ok, errors, entry) and for the
// local state (result, code). The wire status is only Success or Failure (F3).
type outcome struct {
	ok     bool
	errors []string
	// entry is nil when nothing was ever applied: StatusData is then [].
	entry    report.StatusEntry
	checksum string // checksum of the entry
	result   string // local last_run.result
	code     string // local last_run.error_code
	// history is set when the DSC history of the node could not be read.
	history bool
}

func (o *outcome) fail(code, text string) {
	o.ok = false
	o.result = state.ResultFailed
	if o.code == "" {
		o.code = code
	}
	if text != "" {
		o.errors = append(o.errors, logx.Escape(text))
	}
}

// notReleased tells the administrator of the node where to look.
const notReleased = "nothing is applied yet: the server did not release a configuration (check the ring, the tag and the approvals of the node on the server)"

// refreshOutcome decides the outcome of a refresh from its attempts, or from the
// last DSC run when nothing was applied.
func (e *Engine) refreshOutcome(ctx context.Context, st *state.State, at applyAttempts) outcome {
	var out outcome
	if at.last != nil {
		out = e.attemptOutcome(st, at.last)
	} else {
		out = e.idleOutcome(ctx, st)
	}
	out.errors = append(out.errors, at.errors...)
	switch {
	case at.repairFailures > 0:
		// The local copy is not trusted and could not be replaced (R6).
		out.ok, out.result, out.code = false, state.ResultFailed, "mof_integrity_failure"
	case at.failures > 0:
		out.fail("apply_failed", "")
	case at.refused:
		out.result, out.code = state.ResultFailed, "server_refused"
	case at.waiting:
		out.result, out.code = state.ResultFailed, "waiting_for_credentials"
	}
	if out.checksum == "" && at.failures == 0 && !at.waiting && !failedCurrent(st) {
		e.info("apply", notReleased, nil)
	}
	return out
}

// attemptOutcome is the outcome of an apply that reached Start-DscConfiguration.
// The entry is always present and carries the attempted checksum.
func (e *Engine) attemptOutcome(st *state.State, a *apply.Result) outcome {
	out := outcome{ok: a.OK, checksum: a.Checksum, result: state.ResultOK}
	if !a.OK {
		out.fail("apply_failed", "")
	}
	out.errors = escapeAll(a.Script.Errors)
	for _, w := range a.Script.Warnings {
		e.warnHistory(&out, w)
	}
	entry, err := report.DecodeStatusEntry(a.Script.StatusData)
	if err != nil {
		e.warn("report", "malformed status entry", map[string]any{"error": logx.Escape(err.Error())})
		out.fail("malformed_status", err.Error())
		out.checksum = recordedChecksum(st)
	}
	if entry == nil {
		entry = report.ObservedEntry(nil, nil)
	}
	out.entry = entry
	return out
}

// idleOutcome is the outcome of a run that applied nothing: the health of the
// node as the last DSC run left it, unless a later consistency check passed. The
// entry has the recorded checksum and no resource (WithoutResources says why).
//
// The DSC history can be empty (Windows then returns an error, not an empty list) or
// unreadable, often on a node that comes from the LCM. That says nothing of the
// configuration: the outcome is then what the agent recorded itself (failedCurrent).
func (e *Engine) idleOutcome(ctx context.Context, st *state.State) outcome {
	out := outcome{ok: true, checksum: recordedChecksum(st), result: state.ResultOK}
	entry := report.ObservedEntry(nil, nil)
	run, err := e.Script.Report(ctx)
	if err != nil {
		if out.checksum != "" || failedCurrent(st) {
			e.warnHistory(&out, err.Error())
		}
	} else {
		decoded, derr := report.DecodeStatusEntry(run.StatusData)
		if derr != nil {
			e.warn("report", "malformed status entry", map[string]any{"error": logx.Escape(derr.Error())})
			out.fail("malformed_status", derr.Error())
		} else if decoded != nil {
			entry = decoded.WithoutResources()
		}
		// Before the first apply of the agent, the last run is one of the LCM.
		if out.checksum != "" && run.Status != "" && run.Status != report.StatusSuccess && !checkedSince(st, entry.StartDate()) {
			out.fail("last_run_failed", "")
			out.errors = append(out.errors, escapeAll(run.Errors)...)
		}
	}
	if failedCurrent(st) {
		out.fail("last_run_failed", "")
	}
	if out.checksum != "" {
		out.entry = entry
	}
	return out
}

// warnHistory logs that the DSC history could not be read and marks the report. It
// is not a failure of the node.
func (e *Engine) warnHistory(out *outcome, text string) {
	out.history = true
	e.warn("report", "the DSC history of this node cannot be read; the result comes from the agent and from Test-DscConfiguration", map[string]any{"error": logx.Escape(text)})
}

// recordOutcome writes the outcome to the last run and returns an error when the
// run failed, so the run is not taken for a validated one.
func (e *Engine) recordOutcome(st *state.State, out outcome) error {
	st.LastRun.Result = out.result
	st.LastRun.ErrorCode = out.code
	st.LastRun.ConfigName, st.LastRun.Checksum = boundName(st), recordedChecksum(st)
	if out.result == state.ResultFailed {
		return fmt.Errorf("engine: run failed (%s)", out.code)
	}
	return nil
}

// checkOutcome runs the consistency check and, in ApplyAndAutoCorrect, corrects a
// drift. The attempts of the correction are left in at.
func (e *Engine) checkOutcome(ctx context.Context, st *state.State, at *applyAttempts) outcome {
	if st.Reboot != nil {
		// A resource that waits for a reboot is legitimately out of state.
		return e.idleOutcome(ctx, st)
	}
	checksum := recordedChecksum(st)
	out := outcome{ok: true, checksum: checksum, result: state.ResultOK}
	if checksum == "" {
		// Nothing was applied yet: there is nothing to check. A normal start is not
		// a failure, but a first apply that failed still is.
		if failedCurrent(st) {
			out.fail("last_run_failed", "")
		}
		return out
	}
	test, err := e.Script.TestState(ctx)
	if err != nil {
		// "Could not check" is not a drift: nothing is corrected.
		out.fail("check_failed", "the consistency check could not run: "+err.Error())
		out.entry = report.ObservedEntry(nil, nil)
		return out
	}
	out.entry = report.ObservedEntry(test.ResourcesInDesiredState, test.ResourcesNotInDesiredState)
	if test.InDesiredState {
		e.recordCheckPassed(st)
		return out
	}
	if e.Config.Policy.ConfigurationMode != "ApplyAndAutoCorrect" {
		// The server derives the drift from the resource lists; the node itself did
		// not fail.
		out.result = state.ResultDrift
		e.event(logx.EventDrift, logx.LevelWarn, "consistency", "drift detected", map[string]any{"config_name": boundName(st), "checksum": checksum})
		return out
	}
	e.event(logx.EventDrift, logx.LevelWarn, "consistency", "drift detected, correcting it", map[string]any{"config_name": boundName(st), "checksum": checksum})
	e.correctDrift(ctx, st, at)
	if at.last != nil {
		out = e.attemptOutcome(st, at.last)
	}
	out.errors = append(out.errors, at.errors...)
	if at.failures > 0 {
		out.fail("apply_failed", "")
	}
	if len(at.integrity) > 0 {
		out.ok, out.result, out.code = false, state.ResultDrift, "mof_integrity_failure"
	}
	return out
}

// buildRunReport builds the report of a refresh.
func (e *Engine) buildRunReport(st *state.State, jobID string, start time.Time, out *outcome, at applyAttempts, unknownStatuses []string) report.WireReport {
	in := report.RunInput{JobID: jobID, OperationType: report.OperationRefresh}
	// Mark the report so the operator can see that the agent refused to act on an
	// action status it does not know (review B3). The value itself is in the log.
	for _, v := range unknownStatuses {
		e.warn("apply", "unknown action status", map[string]any{"status": v})
	}
	if len(unknownStatuses) > 0 {
		in.Warnings = append(in.Warnings, report.WarnUnknownStatus)
	}
	// A tamper or an accident the operator must see, repaired or not (B3).
	in.Integrity = at.integrity
	return e.buildReport(st, start, in, out)
}

// buildConsistencyReport builds the report of a consistency run.
func (e *Engine) buildConsistencyReport(st *state.State, jobID string, start time.Time, out *outcome, at applyAttempts) report.WireReport {
	in := report.RunInput{JobID: jobID, OperationType: report.OperationConsistency, Integrity: at.integrity}
	return e.buildReport(st, start, in, out)
}

// buildReport completes the input with the outcome and the state, and builds the
// report.
func (e *Engine) buildReport(st *state.State, start time.Time, in report.RunInput, out *outcome) report.WireReport {
	if e.rebootLoop(st) {
		out.fail("reboot_loop", fmt.Sprintf("the configuration still asks for a reboot after %d reboots, the agent stopped rebooting", maxReboots))
		in.Warnings = append(in.Warnings, report.WarnRebootLoop)
	}
	if out.history {
		in.Warnings = append(in.Warnings, report.WarnHistory)
	}
	if e.signerProblem {
		in.Integrity = append(slices.Clone(in.Integrity), mofstore.SignerUnavailable)
	}
	in.Start, in.End = start, e.Now()
	in.OK, in.Errors = out.ok, out.errors
	in.Entry, in.EntryChecksum = out.entry, out.checksum
	in.AppliedChecksum = recordedChecksum(st)
	// Only a reboot that an apply of the agent asked for, never the flag of the last
	// DSC run: that one stays true after the reboot (F11).
	in.Reboot = st.Reboot != nil
	in.AgentVersion = e.AgentVers
	in.FirstReport = !st.ReportedSwitch
	st.ReportedSwitch = true
	return report.NewRunReport(in)
}

// deliverReport sends the report to the server.
func (e *Engine) deliverReport(ctx context.Context, agentID string, rep report.WireReport) error {
	e.info("report", rep.String(), nil)
	return e.Pull.SendReport(ctx, agentID, rep)
}

// checkedSince reports whether a consistency check passed after t.
func checkedSince(st *state.State, t time.Time) bool {
	if len(st.ConfigNames) != 1 {
		return false
	}
	checked := st.Configs[st.ConfigNames[0]].CheckedAt
	return !t.IsZero() && checked.After(t)
}

// failedCurrent reports whether the last apply of the current configuration
// failed: its re-apply after a drift, or its very first apply.
func failedCurrent(st *state.State) bool {
	if len(st.ConfigNames) != 1 {
		return false
	}
	c := st.Configs[st.ConfigNames[0]]
	return c.LastFailedChecksum != "" && (c.Checksum == "" || c.LastFailedChecksum == c.Checksum)
}

// escapeAll escapes untrusted texts before they are put in a report.
func escapeAll(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		out = append(out, logx.Escape(s))
	}
	return out
}

// refuseSeveral reports a node that is bound to several configurations.
// Start-DscConfiguration replaces the current configuration of the node: applying
// two would leave only the last one enforced and tested. This version supports one
// (F10): nothing is applied or repaired and the state is kept as it is.
func (e *Engine) refuseSeveral(ctx context.Context, st *state.State, jobID string, start time.Time, runType string) error {
	out := outcome{checksum: recordedChecksum(st)}
	out.fail("multiple_configurations", "the server returned several configurations for this node; the agent supports one")
	if out.checksum != "" {
		out.entry = report.ObservedEntry(nil, nil)
	}
	e.warn("apply", "several configurations are bound to this node, nothing is done", nil)
	in := report.RunInput{JobID: jobID, OperationType: report.OperationRefresh, Warnings: []string{report.WarnMultipleConfigs}}
	if runType == state.RunTypeConsistency {
		in.OperationType = report.OperationConsistency
	}
	rep := e.buildReport(st, start, in, &out)
	if runType != state.RunTypeConsistency {
		rep = e.withoutKnownEntry(st, rep)
	}
	if err := e.sendReport(ctx, st, rep); err != nil {
		return fmt.Errorf("engine: send report: %w", err)
	}
	return e.recordOutcome(st, out)
}
