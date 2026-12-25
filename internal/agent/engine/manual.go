package engine

import (
	"context"
	"errors"
	"fmt"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/report"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

const reasonManual = "manual"

// StartConfiguration applies the configuration of the node again, changed or
// not. The applied MOF is taken from the store when it is trusted. Otherwise it
// is downloaded, so the server gates still decide.
func (e *Engine) StartConfiguration(ctx context.Context) error {
	st, err := e.State.Load()
	if err != nil {
		return fmt.Errorf("engine: load state: %w", err)
	}
	if !st.Enrolled {
		return ErrNotEnrolled
	}
	if len(st.ConfigNames) != 1 {
		return fmt.Errorf("engine: the node has %d configurations, want 1 (run update-configuration first)", len(st.ConfigNames))
	}
	if st.Reboot != nil {
		return errRebootPending
	}
	if !e.waitLCMIdle(ctx) {
		return errLCMBusy
	}
	name := st.ConfigNames[0]
	start, jobID := e.Now(), e.newJobID()
	e.beginRun(&st, state.RunTypeRefresh, start)

	var at applyAttempts
	checksum := st.Configs[name].Checksum
	if checksum != "" && e.store().Trusted(st, name, checksum) == nil {
		a, err := e.applyStored(ctx, &st, name, checksum, reasonManual)
		at.note(a, err)
		if a != nil && err == nil {
			if err := e.recordApplied(&st, name, checksum, a.JobID); err != nil {
				e.warn("state", "the applied configuration could not be recorded", map[string]any{"error": err.Error()})
			}
		}
	} else {
		a, err := e.applyOne(ctx, &st, name, reasonManual)
		at.note(a, err)
	}

	out := outcome{ok: true, checksum: recordedChecksum(&st), result: state.ResultOK, entry: report.ObservedEntry(nil, nil)}
	if at.last != nil {
		out = e.attemptOutcome(&st, at.last)
	}
	out.errors = append(out.errors, at.errors...)
	switch {
	case at.failures > 0:
		out.fail("apply_failed", "")
	case at.refused:
		out.fail("server_refused", "")
	}

	rep := e.buildRunReport(&st, jobID, start, &out, at, nil)
	if err := e.sendReport(ctx, &st, rep); err != nil {
		e.warn("report", "the report could not be sent", map[string]any{"error": err.Error()})
	}
	err = e.noteRun(&st, e.recordOutcome(&st, out))
	e.rebootIfRequested(ctx, &st)
	if at.refused {
		return errors.Join(err, errors.New("engine: the server refused the download"))
	}
	return err
}
