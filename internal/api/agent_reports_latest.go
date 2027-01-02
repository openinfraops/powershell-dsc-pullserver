package api

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// AgentReportsLatestHandler returns the latest report of an agent. The store is
// injected at route registration (OPT6/F24): the handler holds no sql.DB handle
// and runs no SQL of its own.
func AgentReportsLatestHandler(s *store.NodeStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		agentId := r.PathValue("id")
		if agentId == "" {
			http.Error(w, "Missing agent ID", http.StatusBadRequest)
			return
		}

		raw, err := s.GetLatestReport(agentId)
		if err != nil {
			http.Error(w, "No report found", http.StatusNotFound)
			return
		}
		var report schema.DscReport
		if err := json.Unmarshal([]byte(raw), &report); err != nil {
			slog.Error(fmt.Sprintf("[API][REPORTS] Error parsing JSON: %v", err))
			http.Error(w, "Error parsing JSON", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(report)
	}
}
