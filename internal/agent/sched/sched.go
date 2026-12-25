// Package sched schedules refresh and consistency cycles with jitter, a single
// run lock, per-run timeout and graceful cancellation (WP5).
package sched

import (
	"context"
	"math/rand"
	"sync"
	"time"
)

// Runner is the body of a scheduled run. It receives a ctx that is cancelled
// either when the parent context ends or when the per-run timeout elapses. It
// must return promptly after cancellation.
type Runner func(ctx context.Context) error

// Job describes a single scheduled cycle (refresh or consistency).
type Job struct {
	// Name identifies the cycle for logs ("refresh", "consistency").
	Name string
	// Interval is the nominal period between runs.
	Interval time.Duration
	// Timeout bounds a single run. A run that exceeds it is cancelled with a
	// context-deadline error; the next run still happens.
	Timeout time.Duration
	// Jitter is the maximum +/- random offset added to each scheduled delay
	// (0 disables jitter). It spreads many agents away from a synchronized
	// start time (avoid a thundering herd at a fixed clock tick).
	Jitter time.Duration
}

// Scheduler runs jobs on a per-job timer, coordinates a single in-flight run
// across all jobs, and honours graceful cancellation.
type Scheduler struct {
	mu    sync.Mutex
	rng   *rand.Rand
	now   func() time.Time
	runMu sync.Mutex // process-wide single run lock
}

// New returns a Scheduler with a seeded RNG and the real clock.
func New() *Scheduler {
	return &Scheduler{
		// #nosec G404 -- spreads the delays between agents, it protects nothing
		rng: rand.New(rand.NewSource(time.Now().UnixNano())),
		now: time.Now,
	}
}

// SetClock replaces the time source and RNG seed (tests). Call before Run.
func (s *Scheduler) SetClock(now func() time.Time, seed int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.now = now
	// #nosec G404 -- spreads the delays between agents, it protects nothing
	s.rng = rand.New(rand.NewSource(seed))
}

// Run starts job on a jitter-spread timer and blocks until ctx is done. On
// ctx.Done it returns the first run error (nil when cancelled cleanly). It
// returns immediately without running when Interval is <= 0.
func (s *Scheduler) Run(ctx context.Context, job Job, run Runner) error {
	if job.Interval <= 0 {
		return nil
	}
	timeout := job.Timeout

	// First run after a jittered delay so agents that start together do not all
	// pull at once. Negative jitter is treated as its absolute value here.
	if err := sleepCtx(ctx, abs(s.jitter(job.Jitter))); err != nil {
		return err
	}

	var firstErr error
	for {
		err := s.runOnce(ctx, timeout, run)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		if ctx.Err() != nil {
			return firstErr
		}
		delay := job.Interval + s.jitter(job.Jitter)
		if err := sleepCtx(ctx, delay); err != nil {
			return firstErr
		}
	}
}

// runOnce acquires the process-wide run lock so refresh and consistency never
// run concurrently, and bounds the run with a per-run timeout. If the lock is
// held (an earlier run is still going, past its timeout) this tick is skipped
// rather than queueing a second concurrent run.
func (s *Scheduler) runOnce(ctx context.Context, timeout time.Duration, run Runner) error {
	if !s.runMu.TryLock() {
		return nil
	}
	defer s.runMu.Unlock()

	runCtx := ctx
	var cancel context.CancelFunc
	if timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	return run(runCtx)
}

// jitter returns a value in [-max, +max) using the scheduler RNG.
func (s *Scheduler) jitter(max time.Duration) time.Duration {
	if max <= 0 {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delta := s.rng.Float64()*2 - 1
	return time.Duration(delta * float64(max))
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		// Still honour cancellation on a zero delay.
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
			return nil
		}
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func abs(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}
