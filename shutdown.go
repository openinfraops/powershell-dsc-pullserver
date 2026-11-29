package main

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"go-dsc-pull/internal/logs"
	"go-dsc-pull/internal/monitor"
)

// shutdownServers bloque jusqu'à l'arrêt déclenché soit par l'annulation du
// contexte (Stop/Shutdown du service Windows ou signal OS), soit par l'échec
// d'un listener de serveur (port déjà utilisé, etc.). Dans les deux cas, il
// exécute un Shutdown gracieux de tous les serveurs passés puis retourne
// l'éventuelle erreur de listener, afin que la couche appelante puisse
// propager un code de sortie non nul.
//
// Issue #72 : les goroutines de listener ne doivent plus appeler os.Exit,
// ce qui court-circuitait les defers (fermeture du pool DB, flush des logs,
// CloseSyslog). Elles signalent désormais leur erreur sur srvErr ; ce helper
// la reçoit, arrête proprement les serveurs et la renvoie.
func shutdownServers(ctx context.Context, srvErr <-chan error, servers ...*http.Server) error {
	var runErr error
	select {
	case <-ctx.Done():
		runErr = nil
	case err := <-srvErr:
		logs.WriteLogFile(fmt.Sprintf("ERROR [SERVER] A listener failed, shutting down: %v", err))
		runErr = err
	}
	// Signale aux consommateurs (GET /health) que le processus s'arrête :
	// pendant la fenêtre de shutdown gracieux, workers.alive passe à false.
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
