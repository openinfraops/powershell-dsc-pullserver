//go:build windows

package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"
)

type execResult struct {
	stop bool
	code uint32
}

// runExecute runs Execute in a goroutine and exposes its result via a channel.
// The status channel is buffered enough so Execute never blocks on its status
// emissions during the test.
func runExecute(t *testing.T, s *appService, r chan svc.ChangeRequest, status chan svc.Status) <-chan execResult {
	t.Helper()
	resultCh := make(chan execResult, 1)
	go func() {
		stop, code := s.Execute(nil, r, status)
		resultCh <- execResult{stop, code}
	}()
	return resultCh
}

// waitForServiceStatus reads the status channel until the expected state is observed.
func waitForServiceStatus(t *testing.T, ch <-chan svc.Status, want svc.State) {
	t.Helper()
	timeout := time.NewTimer(5 * time.Second)
	defer timeout.Stop()
	for {
		select {
		case s := <-ch:
			if s.State == want {
				return
			}
		case <-timeout.C:
			t.Fatalf("timed out waiting for service status %v", want)
		}
	}
}

// TestExecute_ListenerErrorExitNonZero: runFunc fails on its own (e.g. a
// listener "port already in use"). Execute must then request shutdown with a
// non-zero exit code (1) — the first acceptance criterion on the service side.
func TestExecute_ListenerErrorExitNonZero(t *testing.T) {
	runFunc := func(ctx context.Context) error {
		return errors.New("listen tcp :8080: bind: address already in use")
	}
	s := &appService{runFunc: runFunc}

	r := make(chan svc.ChangeRequest)
	status := make(chan svc.Status, 16)

	resultCh := runExecute(t, s, r, status)
	res := <-resultCh
	if res.stop {
		t.Fatalf("expected stop=false (stop triggered by runFunc alone), got %v", res.stop)
	}
	if res.code != 1 {
		t.Fatalf("expected exit code 1 on listener error, got %d", res.code)
	}
}

// TestExecute_StopCommandExitNonZero: a Stop/Shutdown from the SCM cancels the
// context, runFunc returns an error during shutdown, and Execute propagates a
// non-zero exit code.
func TestExecute_StopCommandExitNonZero(t *testing.T) {
	runFunc := func(ctx context.Context) error {
		<-ctx.Done()
		return errors.New("listener failed during shutdown")
	}
	s := &appService{runFunc: runFunc}

	r := make(chan svc.ChangeRequest)
	status := make(chan svc.Status, 16)

	resultCh := runExecute(t, s, r, status)
	waitForServiceStatus(t, status, svc.Running)

	r <- svc.ChangeRequest{Cmd: svc.Stop}
	res := <-resultCh
	if res.stop {
		t.Fatalf("expected stop=false, got %v", res.stop)
	}
	if res.code != 1 {
		t.Fatalf("expected exit code 1 on stop-with-error, got %d", res.code)
	}
}

// TestExecute_StopCommandCleanExit: a Stop/Shutdown with runFunc that ends
// without error must return exit code 0 (clean shutdown).
func TestExecute_StopCommandCleanExit(t *testing.T) {
	runFunc := func(ctx context.Context) error {
		<-ctx.Done()
		return nil
	}
	s := &appService{runFunc: runFunc}

	r := make(chan svc.ChangeRequest)
	status := make(chan svc.Status, 16)

	resultCh := runExecute(t, s, r, status)
	waitForServiceStatus(t, status, svc.Running)

	r <- svc.ChangeRequest{Cmd: svc.Stop}
	res := <-resultCh
	if res.stop {
		t.Fatalf("expected stop=false, got %v", res.stop)
	}
	if res.code != 0 {
		t.Fatalf("expected exit code 0 on clean stop, got %d", res.code)
	}
}
