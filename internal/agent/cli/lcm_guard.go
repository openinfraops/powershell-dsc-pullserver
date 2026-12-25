package cli

import (
	"context"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/lcm"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/logx"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/sched"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// neutraliseHint is the command that makes the LCM neutral.
const neutraliseHint = "run `dsc-agent lcm neutralise`"

// checkLcm reads the LCM, records what it saw in the state and returns the
// status. It never changes the LCM: only `dsc-agent lcm neutralise` does.
func (a *App) checkLcm(ctx context.Context) (status string, err error) {
	s, err := a.lcmManager().Read(ctx)
	switch {
	case err != nil:
		status = state.LCMUnreadable
	case lcm.IsNeutral(s):
		status = state.LCMNeutral
	default:
		status = state.LCMNotNeutral
	}
	a.recordLcmStatus(status)
	return status, err
}

// recordLcmStatus writes the status when it changed. It is information for
// `dsc-agent status`: a failure to write it changes nothing for the caller.
func (a *App) recordLcmStatus(status string) {
	store := a.stateStore()
	if st, err := store.Load(); err == nil && st.LCMStatus == status {
		return
	}
	_ = store.Update(func(st *state.State) error { st.LCMStatus = status; return nil })
}

// lcmGuard reports whether the agent may act. There is one actor on the node: when
// the LCM is not neutral, or cannot be read, the service does nothing at all.
func (a *App) lcmGuard(ctx context.Context, logger *logx.Logger) bool {
	status, err := a.checkLcm(ctx)
	switch status {
	case state.LCMNeutral:
		return true
	case state.LCMNotNeutral:
		logger.Event(logx.EventLcmNotNeutral, logx.LevelWarn, "lcm", "the LCM is not neutral, the agent does nothing; "+neutraliseHint, nil)
	default:
		logger.Warn("lcm", "cannot read the LCM, the agent does nothing", map[string]any{"error": logx.Escape(err.Error())})
	}
	return false
}

// guarded runs body only while the LCM is neutral. The cycles resume by themselves
// once it is.
func (a *App) guarded(logger *logx.Logger, body sched.Runner) sched.Runner {
	return func(ctx context.Context) error {
		if !a.lcmGuard(ctx, logger) {
			return nil
		}
		release, ok, err := a.stateStore().TryRunLock()
		if err != nil {
			logger.Warn("svc", "cannot take the run lock, cycle skipped", map[string]any{"error": logx.Escape(err.Error())})
			return nil
		}
		if !ok {
			logger.Info("svc", "another run is in progress, cycle skipped", nil)
			return nil
		}
		defer release()
		return body(ctx)
	}
}
