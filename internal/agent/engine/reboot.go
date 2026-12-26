package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/apply"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/lcm"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/logx"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/mofstore"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/report"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

const (
	// maxReboots is the number of consecutive reboots the agent triggers for one
	// checksum before it stops.
	maxReboots = 5
	// bootTolerance absorbs the drift of a boot time computed from the uptime.
	bootTolerance = 2 * time.Minute
	// lcmPoll x lcmPolls = 10 minutes: how long a resume waits for a busy LCM.
	lcmPoll  = 15 * time.Second
	lcmPolls = 40
	// triggerTimeout bounds the call that asks Windows to restart.
	triggerTimeout = 30 * time.Second
	// storedReportFile keeps, in the work directory, a report that could not be sent
	// before a reboot.
	storedReportFile = "unsent-report.json"
)

// RebootHandler restarts the machine and knows when it was started. It is
// satisfied by reboot.Machine.
type RebootHandler interface {
	TriggerReboot(ctx context.Context) error
	BootTime() (time.Time, error)
}

// LCMStater returns the LCMState (Idle, Busy...).
type LCMStater interface {
	LCMState(ctx context.Context) (string, error)
}

// errRebootPending: this checksum waits for a reboot and must not be applied again.
var errRebootPending = errors.New("this configuration waits for a reboot")

// errLCMBusy: the LCM was still busy when the resume gave up waiting.
var errLCMBusy = errors.New("the LCM is still busy after the reboot")

// noteReboot updates the reboot state after an apply of this run, the only thing
// that creates it. An apply that ends without asking for a reboot clears it and the
// counter; one that asks replaces it. A status read during an idle cycle never gets
// here.
func (e *Engine) noteReboot(st *state.State, name, jobID string, a *apply.Result) {
	c := st.Configs[name]
	if !a.Script.RebootRequested {
		if st.Reboot == nil && c.RebootCount == 0 {
			return
		}
		st.Reboot, c.RebootChecksum, c.RebootCount = nil, "", 0
	} else {
		if c.RebootChecksum != a.Checksum {
			c.RebootChecksum, c.RebootCount = a.Checksum, 0
		}
		st.Reboot = &state.RebootState{
			JobID: jobID, ConfigName: name, Checksum: a.Checksum, Phase: state.RebootRequested,
			RequestedAt: e.Now(), Attempts: c.RebootCount,
		}
		if e.Reboot != nil {
			if boot, err := e.Reboot.BootTime(); err == nil {
				st.Reboot.BootTimeBefore = boot
			} else {
				e.warn("reboot", "cannot read the boot time", map[string]any{"error": err.Error()})
			}
		}
		e.logRebootRequest(st.Reboot)
	}
	st.Configs[name] = c
	if err := e.saveState(st); err != nil {
		e.warn("state", "cannot save the state", map[string]any{"error": err.Error()})
	}
}

func (e *Engine) logRebootRequest(rb *state.RebootState) {
	fields := map[string]any{"config_name": rb.ConfigName, "checksum": rb.Checksum, "attempts": rb.Attempts}
	switch {
	case !e.Config.Policy.RebootIfNeeded:
		e.event(logx.EventRebootRequested, logx.LevelWarn, "reboot", "reboot requested by the configuration, not started: the policy does not allow it", fields)
	case rb.Attempts >= maxReboots:
		e.event(logx.EventRebootRequested, logx.LevelError, "reboot", "reboot loop: the configuration still asks for a reboot, the agent stops rebooting", fields)
	default:
		e.event(logx.EventRebootRequested, logx.LevelWarn, "reboot", "reboot requested by the configuration", fields)
	}
}

// rebootLoop reports whether the agent stopped rebooting for this checksum.
func (e *Engine) rebootLoop(st *state.State) bool {
	return st.Reboot != nil && e.Config.Policy.RebootIfNeeded && st.Reboot.Attempts >= maxReboots
}

// rebootIfRequested starts the requested reboot when the policy allows it. It runs
// last, when the run is reported and saved. The phase is saved before Windows is
// asked: without that record the agent would not know that it already tried. A
// failed request goes back to "requested" and is tried again at the next cycle.
func (e *Engine) rebootIfRequested(ctx context.Context, st *state.State) {
	rb := st.Reboot
	if rb == nil || e.Reboot == nil || !e.Config.Policy.RebootIfNeeded ||
		rb.Phase != state.RebootRequested || rb.Attempts >= maxReboots {
		return
	}
	// The service is being stopped: the next start takes over. An expired run
	// timeout is not a reason to skip the reboot.
	if errors.Is(ctx.Err(), context.Canceled) {
		return
	}
	result := st.LastRun.Result
	set := func(phase string, attempts int, lastResult string) error {
		rb.Phase, rb.Attempts, st.LastRun.Result = phase, attempts, lastResult
		if n := len(st.Runs); n > 0 {
			st.Runs[n-1].Result = lastResult
		}
		if c, ok := st.Configs[rb.ConfigName]; ok {
			c.RebootCount = attempts
			st.Configs[rb.ConfigName] = c
		}
		return e.saveState(st)
	}
	attempts := rb.Attempts
	if err := set(state.RebootTriggered, attempts+1, state.ResultReboot); err != nil {
		e.warn("reboot", "reboot not started: the state cannot be saved", map[string]any{"error": err.Error()})
		return
	}
	e.info("reboot", "triggering reboot", map[string]any{"attempts": rb.Attempts})
	tctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), triggerTimeout)
	defer cancel()
	if err := e.Reboot.TriggerReboot(tctx); err != nil {
		e.warn("reboot", "reboot could not be started, it will be tried again", map[string]any{"error": err.Error()})
		if err := set(state.RebootRequested, attempts, result); err != nil {
			e.warn("state", "cannot save the state", map[string]any{"error": err.Error()})
		}
	}
}

// hasRebooted compares the boot time with the one noted when the reboot was
// requested, whoever restarted the machine.
func (e *Engine) hasRebooted(rb *state.RebootState) bool {
	if e.Reboot == nil {
		return false
	}
	boot, err := e.Reboot.BootTime()
	if err != nil {
		e.warn("reboot", "cannot read the boot time", map[string]any{"error": err.Error()})
		return false
	}
	if rb.BootTimeBefore.IsZero() {
		return boot.After(rb.RequestedAt)
	}
	// In both directions: a corrected clock can move the boot time back.
	return boot.Sub(rb.BootTimeBefore).Abs() > bootTolerance
}

// ResumeAfterReboot is called at service start, once the LCM is known to be
// neutral and before any cycle. It sends the report that could not be sent before
// the reboot, then does what action_after_reboot says.
func (e *Engine) ResumeAfterReboot(ctx context.Context) error {
	st, err := e.State.Load()
	if err != nil {
		return fmt.Errorf("engine: load state: %w", err)
	}
	if !st.Enrolled {
		return nil
	}
	e.sendStoredReport(ctx)
	_, err = e.afterReboot(ctx, &st)
	return err
}

// afterReboot does nothing until the machine has rebooted. Then it clears the
// reboot (StopConfiguration) or re-applies the stored configuration at once, without
// the server (ContinueConfiguration). handled is true when this took the place of the
// cycle.
func (e *Engine) afterReboot(ctx context.Context, st *state.State) (handled bool, err error) {
	rb := st.Reboot
	if rb == nil || !e.hasRebooted(rb) {
		return false, nil
	}
	if e.seenReboot != rb.JobID {
		e.seenReboot = rb.JobID
		e.event(logx.EventRebootPerformed, logx.LevelInfo, "reboot", "reboot performed", map[string]any{"config_name": rb.ConfigName, "checksum": rb.Checksum})
	}
	if e.Config.Policy.ActionAfterReboot != config.ActionContinue {
		return false, e.clearReboot(st)
	}
	if _, known := st.Configs[rb.ConfigName]; !known || e.store().Trusted(*st, rb.ConfigName, rb.Checksum) != nil {
		// The next refresh downloads what is needed.
		e.warn("reboot", "the stored MOF cannot be applied again, waiting for the next refresh", map[string]any{"config_name": rb.ConfigName})
		return false, e.clearReboot(st)
	}
	return true, e.resume(ctx, st)
}

func (e *Engine) clearReboot(st *state.State) error {
	st.Reboot = nil
	if err := e.saveState(st); err != nil {
		return fmt.Errorf("engine: save state: %w", err)
	}
	return nil
}

// resume re-applies the stored MOF after a reboot, as a run of its own.
func (e *Engine) resume(ctx context.Context, st *state.State) error {
	start, jobID := e.Now(), e.newJobID()
	e.beginRun(st, state.RunTypeResume, start)
	name, checksum := st.Reboot.ConfigName, st.Reboot.Checksum
	var at applyAttempts
	var out outcome
	if !e.waitLCMIdle(ctx) {
		// The reboot stays noted: tried again at the next cycle.
		out = outcome{checksum: recordedChecksum(st), entry: report.ObservedEntry(nil, nil)}
		out.fail("lcm_busy", errLCMBusy.Error())
	} else {
		a, err := e.applyStored(ctx, st, name, checksum, reasonReboot)
		at.note(a, err)
		if a == nil {
			// Not even started: nothing asks for a reboot any more.
			st.Reboot = nil
		}
		if a != nil && err == nil {
			err = e.recordApplied(st, name, checksum, a.JobID)
		}
		if a != nil {
			out = e.attemptOutcome(st, a)
		} else {
			out = outcome{checksum: recordedChecksum(st), entry: report.ObservedEntry(nil, nil)}
		}
		out.errors = append(out.errors, at.errors...)
		if err != nil {
			out.fail("apply_failed", "")
		}
	}
	rep := e.buildRunReport(st, jobID, start, &out, at, nil)
	if err := e.sendReport(ctx, st, rep); err != nil {
		// The resume does not need the server.
		e.warn("report", "the report of the resumed configuration could not be sent", map[string]any{"error": logx.Escape(err.Error())})
	}
	err := e.noteRun(st, e.recordOutcome(st, out))
	e.rebootIfRequested(ctx, st)
	return err
}

// waitLCMIdle waits until the LCM is not busy, 10 minutes at most.
func (e *Engine) waitLCMIdle(ctx context.Context) bool {
	if e.LCM == nil {
		return true
	}
	for i := 0; ; i++ {
		s, err := e.LCM.LCMState(ctx)
		if err == nil && !strings.EqualFold(s, lcm.StateBusy) {
			return true
		}
		if err != nil {
			e.warn("lcm", "cannot read the state of the LCM", map[string]any{"error": logx.Escape(err.Error())})
		}
		if i >= lcmPolls || e.Sleep(ctx, lcmPoll) != nil {
			return false
		}
	}
}

// sleep waits for d or until ctx ends.
func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// sendReport delivers a report. When it cannot be sent and a reboot is requested,
// the report is kept for the next start: it must not delay the reboot.
func (e *Engine) sendReport(ctx context.Context, st *state.State, rep report.WireReport) error {
	path := filepath.Join(e.Work.Root(), storedReportFile)
	err := e.deliverReport(ctx, st.AgentID, rep)
	e.noteReported(st, rep, err)
	if err == nil {
		// A newer report reached the server: an older one would only confuse it.
		_ = os.Remove(path)
		return nil
	}
	if st.Reboot != nil {
		if serr := e.storeReport(path, rep); serr != nil {
			e.warn("report", "the unsent report cannot be kept", map[string]any{"error": serr.Error()})
		}
	}
	return err
}

func (e *Engine) storeReport(path string, rep report.WireReport) error {
	data, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	if err := e.Guard.Ensure(filepath.Dir(path)); err != nil {
		return err
	}
	_, err = mofstore.WriteFile(path, data)
	return err
}

// sendStoredReport sends the report kept before a reboot. It is deleted when it was
// sent or cannot be read, and kept when the server cannot be reached.
func (e *Engine) sendStoredReport(ctx context.Context) {
	path := filepath.Join(e.Work.Root(), storedReportFile)
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var rep report.WireReport
	if err := json.Unmarshal(data, &rep); err != nil {
		e.warn("report", "the kept report is not readable and is dropped", map[string]any{"error": err.Error()})
	} else if err := e.deliverReport(ctx, e.AgentID, rep); err != nil {
		e.warn("report", "the kept report still cannot be sent", map[string]any{"error": logx.Escape(err.Error())})
		return
	}
	_ = os.Remove(path)
}
