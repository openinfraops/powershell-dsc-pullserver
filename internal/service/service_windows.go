//go:build windows

package service

import (
	"context"
	"fmt"

	"golang.org/x/sys/windows/svc"
)

// StartWindowsService starts the application as a Windows service.
//
// runFunc receives a cancelable context: it is canceled on a clean service stop
// (Stop / Shutdown) or, in non-service mode, when the program ends.
// runFunc must honor ctx.Done() to cleanly stop its background goroutines
// (scheduled workers, HTTP servers) before returning.
func StartWindowsService(runFunc func(ctx context.Context) error) error {
	isService, err := svc.IsWindowsService()
	if err != nil {
		return fmt.Errorf("[SERVICE] Error detecting service mode: %v", err)
	}
	if isService {
		return svc.Run(ServiceName, &appService{runFunc: runFunc})
	}
	// If not in service mode, run normally. Create a cancelable context to allow
	// a clean shutdown of the process.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	return runFunc(ctx)
}

// appService implements svc.Handler
type appService struct {
	runFunc func(ctx context.Context) error
}

func (s *appService) Execute(args []string, r <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown
	status <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	var runErr error
	go func() {
		defer close(done)
		runErr = s.runFunc(ctx)
	}()

	status <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}
	for {
		select {
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				<-done
				if runErr != nil {
					return false, 1
				}
				return false, 0
			}
		case <-done:
			// runFunc ended on its own (e.g. a listener failed).
			// If it returned an error, report it to the SCM with a non-zero exit
			// code; otherwise the shutdown is considered normal.
			if runErr != nil {
				status <- svc.Status{State: svc.StopPending}
				return false, 1
			}
			return false, 0
		}
	}
}
