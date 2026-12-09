package handlers

import (
	"encoding/json"
	"net/http"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/logs"
)

// DriftEventsListHandler handles GET /api/v1/drift_events. Filters: status
// (open/resolved), agent_id, limit, offset. Returns the detected configuration
// drift events, newest first, enriched with the node name.
func DriftEventsListHandler(w http.ResponseWriter, r *http.Request) {
	database := db.Shared()
	f := db.DriftEventFilter{
		Status:  r.URL.Query().Get("status"),
		AgentID: r.URL.Query().Get("agent_id"),
		Offset:  parseIntDefault(r.URL.Query().Get("offset"), 0),
		Limit:   parseIntDefault(r.URL.Query().Get("limit"), 100),
	}
	events, err := db.ListDriftEvents(database, f)
	if err != nil {
		logs.WriteLogFile("DriftEventsListHandler: DB query error: " + err.Error())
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
