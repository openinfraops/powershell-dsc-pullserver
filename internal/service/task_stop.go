package service

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
)

// ErrTaskStopped is the outcome of a run that an administrator stopped.
var ErrTaskStopped = errors.New("stopped by an administrator")

// StopState tells whether the current run of a task can be stopped.
type StopState int

const (
	// StopImpossible: nothing runs, or the run cannot be interrupted (any more).
	StopImpossible StopState = iota
	// StopPossible: the run can be stopped.
	StopPossible
	// StopAsked: the run was asked to stop and has not ended yet.
	StopAsked
)

// taskStop interrupts the run that holds a taskSlot. A run cannot be stopped until it
// declares that it can, with StoppableRun.
type taskStop struct {
	mu     sync.Mutex
	state  StopState
	cancel context.CancelCauseFunc
	count  atomic.Uint64 // number of stops asked since the start of the server
}

// reset forgets the previous run.
func (s *taskStop) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		s.cancel(nil)
	}
	s.state, s.cancel = StopImpossible, nil
}

// StoppableRun is called by the current run of a task when it can be interrupted. The
// context ends when an administrator stops the run. The run calls finish before the part
// that must not be interrupted: it returns ErrTaskStopped when the stop came first, and
// refuses any later stop otherwise.
func StoppableRun(key string) (ctx context.Context, finish func() error) {
	slot := slotOf(key)
	s := &slot.stop
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, cancel := context.WithCancelCause(context.Background())
	s.state, s.cancel = StopPossible, cancel
	return ctx, func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if errors.Is(context.Cause(ctx), ErrTaskStopped) {
			return ErrTaskStopped
		}
		s.state = StopImpossible
		return nil
	}
}

// StopTask asks the current run of a task to stop and returns the state found: the stop
// is new only for StopPossible. It does not wait for the end of the run.
func StopTask(key string) StopState {
	s := &slotOf(key).stop
	s.mu.Lock()
	defer s.mu.Unlock()
	found := s.state
	if found == StopPossible {
		s.state = StopAsked
		s.count.Add(1)
		s.cancel(ErrTaskStopped)
	}
	return found
}

// TaskStopState returns the state that StopTask would find.
func TaskStopState(key string) StopState {
	s := &slotOf(key).stop
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

// TaskOutcome returns the status and the message to record for a run that ended.
func TaskOutcome(message string, err error) (status, recorded string) {
	switch {
	case errors.Is(err, ErrTaskStopped):
		return "cancelled", "Stopped by an administrator"
	case err != nil:
		return "error", err.Error()
	}
	return "success", message
}
