package main

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/monitor"
)

// shutdownServers blocks until shutdown is triggered either by context
// cancellation (Windows service Stop/Shutdown or OS signal) or by a failed
// server listener (port already in use, etc.). In both cases it performs a
// graceful Shutdown of all passed servers then returns the eventual listener
// error, so the calling layer can propagate a non-zero exit code.
//
// Issue #72: listener goroutines must no longer call os.Exit, which used to
// bypass the defers (DB pool close, log flush, CloseSyslog). They now report
// their error on srvErr; this helper receives it, stops the servers cleanly and
// returns it.
func shutdownServers(ctx context.Context, srvErr <-chan error, servers ...*http.Server) error {
	var runErr error
	select {
	case <-ctx.Done():
		runErr = nil
	case err := <-srvErr:
		logs.WriteLogFile(fmt.Sprintf("ERROR [SERVER] A listener failed, shutting down: %v", err))
		runErr = err
	}
	// Signals to consumers (GET /health) that the process is stopping: during the
	// graceful shutdown window, workers.alive becomes false.
	monitor.SetShutdown()
	logs.WriteLogFile("INFO [SHUTDOWN] Shutdown requested, closing HTTP servers ...")
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()
	for _, srv := range servers {
		_ = srv.Shutdown(shutdownCtx)
	}
	logs.WriteLogFile("INFO [SHUTDOWN] HTTP servers stopped cleanly.")
	return runErr
}
