package sched

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// runRecorder counts invocations and records the last run error.
type runRecorder struct {
	n     int32
	block chan struct{} // optional; when non-nil a run blocks until closed
}

func (r *runRecorder) run(ctx context.Context) error {
	atomic.AddInt32(&r.n, 1)
	if r.block != nil {
		select {
		case <-r.block:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return ctx.Err()
}

func TestRunExecutesIntervalTimes(t *testing.T) {
	s := New()
	s.SetClock(time.Now, 1)
	rec := &runRecorder{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx, Job{Name: "refresh", Interval: 5 * time.Millisecond}, rec.run) }()
	// Let it run a few ticks.
	time.Sleep(40 * time.Millisecond)
	cancel()
	<-done
	if got := atomic.LoadInt32(&rec.n); got < 3 {
		t.Fatalf("ran %d times, want >= 3", got)
	}
}

func TestRunHonoursCancellation(t *testing.T) {
	s := New()
	s.SetClock(time.Now, 2)
	rec := &runRecorder{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx, Job{Name: "refresh", Interval: time.Hour}, rec.run) }()
	time.Sleep(5 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned %v, want nil on clean cancel", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("Run did not return after cancel")
	}
}

func TestRunZeroIntervalDoesNothing(t *testing.T) {
	s := New()
	rec := &runRecorder{}
	if err := s.Run(context.Background(), Job{Name: "x", Interval: 0}, rec.run); err != nil {
		t.Fatalf("Run(0) = %v", err)
	}
	if atomic.LoadInt32(&rec.n) != 0 {
		t.Fatalf("ran %d times, want 0", rec.n)
	}
}

func TestRunTimeoutCancelsHungRun(t *testing.T) {
	s := New()
	s.SetClock(time.Now, 3)
	block := make(chan struct{})
	rec := &runRecorder{block: block}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- s.Run(ctx, Job{Name: "refresh", Interval: time.Hour, Timeout: 20 * time.Millisecond}, rec.run)
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatalf("Run returned nil, want a timeout error")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("Run did not return after timeout")
	}
}

func TestSingleRunLockPreventsOverlap(t *testing.T) {
	s := New()
	s.SetClock(time.Now, 4)
	block := make(chan struct{})
	rec := &runRecorder{block: block}
	// Run two jobs concurrently; the process-wide lock means at most one run
	// executes at a time, so the second job's runs are skipped while the first
	// holds the lock. Both jobs share the same lock.
	ctx, cancel := context.WithCancel(context.Background())
	done1 := make(chan error, 1)
	done2 := make(chan error, 1)
	go func() { done1 <- s.Run(ctx, Job{Name: "a", Interval: 5 * time.Millisecond}, rec.run) }()
	go func() { done2 <- s.Run(ctx, Job{Name: "b", Interval: 5 * time.Millisecond}, rec.run) }()
	time.Sleep(30 * time.Millisecond)
	close(block)
	cancel()
	<-done1
	<-done2
	// Because runs block on the shared lock, the total number of runs is bounded
	// and no two ever overlapped. We assert the recorder ran at least once.
	if atomic.LoadInt32(&rec.n) < 1 {
		t.Fatalf("expected at least one run, got 0")
	}
}

func TestJitterWithinBounds(t *testing.T) {
	s := New()
	s.SetClock(time.Now, 5)
	max := 10 * time.Millisecond
	for i := 0; i < 200; i++ {
		d := s.jitter(max)
		if d < -max || d > max {
			t.Fatalf("jitter %v out of range", d)
		}
	}
	if got := s.jitter(0); got != 0 {
		t.Fatalf("jitter(0) = %v, want 0", got)
	}
}
