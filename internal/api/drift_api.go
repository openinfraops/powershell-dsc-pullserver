package api

import (
	"database/sql"
	"encoding/json"
	"net/http"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// DriftEventsListHandler handles GET /api/v1/drift_events. Filters: status
// (open/resolved), agent_id, limit, offset. Returns the detected configuration
// drift events, newest first, enriched with the node name. The pool is injected
// at route registration (OPT6/F24).
func DriftEventsListHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		f := store.DriftEventFilter{
			Status:  r.URL.Query().Get("status"),
			AgentID: r.URL.Query().Get("agent_id"),
			Offset:  parseIntDefault(r.URL.Query().Get("offset"), 0),
			Limit:   parseIntDefault(r.URL.Query().Get("limit"), 100),
		}
		events, err := store.ListDriftEvents(dbConn, f)
		if err != nil {
			logs.Errorf("DriftEventsListHandler: DB query error: %s", err.Error())
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}
		out := map[string]interface{}{
			"events": events,
			"count":  len(events),
			"offset": f.Offset,
			"limit":  f.Limit,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	}
}
