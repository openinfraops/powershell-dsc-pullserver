package api

import (
	"encoding/json"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"net/http"
)

// AgentConfigsAPIHandler returns the list of configurations for a given agent.
// The store is injected at route registration (OPT6/F24).
func AgentConfigsAPIHandler(s *store.NodeStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		agentId := r.PathValue("id")
		if agentId == "" {
			http.Error(w, "Missing agent ID", http.StatusBadRequest)
			return
		}

		configs, err := s.AgentConfigNames(agentId)
		if err != nil {
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(configs)
	}
}
