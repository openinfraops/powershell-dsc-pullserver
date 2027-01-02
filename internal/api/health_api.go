package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/buildinfo"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/monitor"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// healthResponse is the JSON payload of GET /health. It is intentionally
// unauthenticated so load balancers, health checks and Zabbix can probe it, and
// it exposes no node names or secrets.
type healthResponse struct {
	Status  string `json:"status"`
	Version string `json:"version"`
	DB      struct {
		Reachable bool   `json:"reachable"`
		Error     string `json:"error,omitempty"`
	} `json:"db"`
	Workers struct {
		// Alive reflects whether the process is able to do work: it is true
		// while the server is not shutting down and the database is reachable.
		// The server is single-process, so there is no separate worker pool to
		// probe; "alive" is a proxy for process + database health.
		Alive        bool `json:"alive"`
		RunningTasks int  `json:"running_tasks"`
	} `json:"workers"`
}

// healthTimeout is the time given to the database. A database that hangs must give a 503, and
// not a probe without an answer. Zabbix waits for 3 seconds by default.
const healthTimeout = 2 * time.Second

// shuttingDown is monitor.ShuttingDown. A variable, because a test cannot reset the state of
// the process.
var shuttingDown = monitor.ShuttingDown

// lastHealthErrorLog is the time of the last line written by logHealthError, in Unix seconds.
var lastHealthErrorLog atomic.Int64

// logHealthError writes the error of the database in the log, once a minute at most: anyone
// can call /health.
func logHealthError(err error) {
	now, last := time.Now().Unix(), lastHealthErrorLog.Load()
	if now-last >= 60 && lastHealthErrorLog.CompareAndSwap(last, now) {
		logs.Errorf("[HEALTH] The database cannot be read: %v", err)
	}
}

// HealthHandler returns the unauthenticated GET /health endpoint. The code follows the
// status, because a load balancer only reads the code: 200 when it is "ok", 503 otherwise.
func HealthHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		resp := healthResponse{Status: "ok", Version: buildinfo.Version}
		code := http.StatusOK

		// Not the context of the request: a probe that leaves early is not an error of the
		// database, and must not be logged as one.
		ctx, cancel := context.WithTimeout(context.Background(), healthTimeout)
		defer cancel()
		running, err := store.CountRunningSchedulerTasks(ctx, dbConn)
		resp.DB.Reachable = err == nil
		resp.Workers.RunningTasks = running
		if err != nil {
			logHealthError(err)
			// The error itself can name the server, the database or the account.
			resp.DB.Error = "database unreachable"
			resp.Workers.RunningTasks = 0
			resp.Status, code = "degraded", http.StatusServiceUnavailable
		}
		stopping := shuttingDown()
		if stopping {
			resp.Status, code = "unavailable", http.StatusServiceUnavailable
		}
		// "Alive" = process not shutting down AND the database is reachable.
		resp.Workers.Alive = !stopping && resp.DB.Reachable

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		if err := json.NewEncoder(w).Encode(resp); err != nil {
			logs.Warnf("[HEALTH] The answer could not be sent: %v", err)
		}
	}
}
