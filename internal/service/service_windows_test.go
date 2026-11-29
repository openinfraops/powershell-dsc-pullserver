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

// runExecute lance Execute dans une goroutine et expose son résultat via un
// canal. Le canal de statut est suffisamment tamponné pour que Execute ne
// bloque jamais sur ses émissions de statut lors du test.
func runExecute(t *testing.T, s *appService, r chan svc.ChangeRequest, status chan svc.Status) <-chan execResult {
	t.Helper()
	resultCh := make(chan execResult, 1)
	go func() {
		stop, code := s.Execute(nil, r, status)
		resultCh <- execResult{stop, code}
	}()
	return resultCh
}

// waitForServiceStatus lit le canal de statut jusqu'à observer l'état attendu.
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

// TestExecute_ListenerErrorExitNonZero : runFunc échoue de lui-même (par ex.
// un listener "port déjà utilisé"). Execute doit alors demander l'arrêt avec
// un code de sortie non nul (1) — acceptation #1 de l'issue #72 côté service.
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
		t.Fatalf("expected stop=false (arrêt déclenché par runFunc seul), got %v", res.stop)
	}
	if res.code != 1 {
		t.Fatalf("expected exit code 1 on listener error, got %d", res.code)
	}
}

// TestExecute_StopCommandExitNonZero : un Stop/Shutdown du SCM annule le
// contexte, runFunc retourne une erreur pendant l'arrêt, et Execute propage un
// code de sortie non nul.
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

// TestExecute_StopCommandCleanExit : un Stop/Shutdown avec runFunc qui se
// termine sans erreur doit retourner un code de sortie 0 (arrêt propre).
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
