package api

import (
	"database/sql"
	"encoding/json"
	"net/http"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/platform/buildinfo"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/platform/monitor"
	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"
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

// shuttingDown is monitor.ShuttingDown. A variable, because a test cannot reset the state of
// the process.
var shuttingDown = monitor.ShuttingDown

// HealthHandler returns the unauthenticated GET /health endpoint.
func HealthHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		resp := healthResponse{Status: "ok", Version: buildinfo.Version}
		resp.DB.Reachable = true

		running, err := store.CountRunningSchedulerTasks(dbConn)
		if err != nil {
			resp.DB.Reachable = false
			resp.DB.Error = err.Error()
			resp.Status = "degraded"
		} else {
			resp.Workers.RunningTasks = running
		}

		// "Alive" = process not shutting down AND the database is reachable.
		resp.Workers.Alive = !shuttingDown() && resp.DB.Reachable
		switch {
		case shuttingDown():
			resp.Status = "unavailable"
		case !resp.DB.Reachable:
			resp.Status = "degraded"
		default:
			resp.Status = "ok"
		}

		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(resp); err != nil {
			http.Error(w, "Internal error", http.StatusInternalServerError)
		}
	}
}
