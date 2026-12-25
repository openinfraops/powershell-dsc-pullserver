package cli

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/certstore"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/enrol"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/logx"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/pendingkey"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// randInt63 returns a non-negative pseudo-random int64 used for retry jitter.
func randInt63() int64 {
	// #nosec G404 -- spreads the delays between agents, it protects nothing
	return rand.Int63()
}

// enrolRetryInterval is the initial backoff between enrolment retries. The
// service doubles it up to enrolRetryMax (brief 7.2: retry every 15 minutes
// with backoff; brief 11: start 30s, double, cap 15 min, 20% jitter).
const (
	enrolRetryStart = 30 * time.Second
	enrolRetryMax   = 15 * time.Minute
)

// certStore returns the certificate store rooted under the agent data dir.
func (a *App) certStore() *certstore.Store {
	dir := filepath.Join(filepath.Dir(a.ConfigPath), "certs")
	return certstore.NewStore(dir, hostname(), 2048, 365*24*time.Hour, 30)
}

// completeEnrolment records the enrolment in the state, so the service never
// registers again, and only then deletes the pending key: a crash in between must
// not leave a node that is neither enrolled nor able to retry. The LCM is not
// touched: the deployment neutralised it before.
func (a *App) completeEnrolment(agentID string) error {
	if err := a.stateStore().Update(func(st *state.State) error {
		st.Enrolled = true
		st.AgentID = agentID
		st.Enrolment = "enrolled"
		return nil
	}); err != nil {
		return fmt.Errorf("record enrolment: %w", err)
	}
	if err := a.enrolmentStore().Clear(); err != nil {
		return fmt.Errorf("enrolled, but the pending key could not be deleted: %w", err)
	}
	return nil
}

// ensureEnrolled attempts to reach the enrolled state. It returns true when the
// node is enrolled (so the service can run cycles), false when it must keep
// waiting, and an error only on a hard failure. It never registers again once
// enrolled and never holds a key after success or expiry (§7.2).
func (a *App) ensureEnrolled(ctx context.Context, logger *logx.Logger) (bool, error) {
	stStore := a.stateStore()
	st, err := stStore.Load()
	if err != nil {
		return false, fmt.Errorf("load state: %w", err)
	}
	store := a.enrolmentStore()
	if st.Enrolled {
		// A crash between recording the enrolment and deleting the key leaves the key.
		_ = store.Clear()
		return true, nil
	}

	key, err := store.Get()
	if err == pendingkey.ErrExpired {
		// Expired: destroy the file and mark expired; an admin must re-enroll.
		_ = store.Clear()
		_ = stStore.Update(func(s *state.State) error { s.Enrolment = "expired"; return nil })
		logger.Event(logx.EventEnrolmentFailed, logx.LevelWarn, "svc", "enrolment key expired; run `dsc-agent enroll`", nil)
		return false, nil
	}
	if errors.Is(err, os.ErrNotExist) || store.State() == pendingkey.StateNone {
		logger.Info("svc", "not enrolled and no pending key; run `dsc-agent enroll`", nil)
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read pending enrolment key: %w", err)
	}

	// Registering replaces the certificate the server knows for this node, so the
	// LCM must be neutral first (F5).
	if !a.lcmGuard(ctx, logger) {
		return false, nil
	}
	res, rerr := a.attemptEnrol(ctx, key)
	if rerr != nil {
		// Network or internal failure: keep the pending key and retry later.
		logger.Event(logx.EventEnrolmentFailed, logx.LevelWarn, "svc", "enrolment attempt failed; will retry", map[string]any{"error": rerr.Error()})
		return false, nil
	}
	if res.Outcome == enrol.OutcomeEnrolled {
		if err := a.completeEnrolment(res.AgentID); err != nil {
			logger.Warn("svc", "enrolment recorded with a problem", map[string]any{"error": err.Error()})
			st, lerr := stStore.Load()
			return lerr == nil && st.Enrolled, nil
		}
		logger.Event(logx.EventEnrolmentSuccess, logx.LevelInfo, "svc", "enrolment success", map[string]any{"agent_id": res.AgentID})
		return true, nil
	}
	logger.Event(logx.EventEnrolmentFailed, logx.LevelWarn, "svc", "enrolment not accepted yet; will retry", map[string]any{"outcome": res.Outcome.String()})
	return false, nil
}

// waitEnrolled retries enrolment until the node is enrolled, using exponential
// backoff with jitter, or until the context is cancelled. When there is no
// pending key and the node is not enrolled it keeps waiting for the
// administrator to run `dsc-agent enroll` (§7.2).
func (a *App) waitEnrolled(ctx context.Context, logger *logx.Logger) error {
	backoff := enrolRetryStart
	for {
		done, err := a.ensureEnrolled(ctx, logger)
		if err != nil {
			return err
		}
		if done {
			return nil
		}
		// Exponential backoff with 20% jitter (brief 11).
		wait := backoff + time.Duration(int64(backoff/5)*(randInt63()%5))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		backoff *= 2
		if backoff > enrolRetryMax {
			backoff = enrolRetryMax
		}
	}
}
