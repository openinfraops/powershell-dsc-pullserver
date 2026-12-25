package api

import (
	"encoding/json"
	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"
	"log/slog"
	"net/http"
	"time"
)

// AgentByIdAPIHandler returns the info of a given agent. The store is injected at
// route registration (OPT6/F24): the handler holds no sql.DB handle and runs no
// SQL of its own.
func AgentByIdAPIHandler(s *store.NodeStore) http.HandlerFunc {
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

		a, err := s.GetAgentByID(agentId)
		if err != nil {
			http.Error(w, "Agent not found", http.StatusNotFound)
			return
		}

		// Adds the associated configurations
		configs, err := store.GetAgentConfigurations(s.DB(), agentId)
		if err == nil {
			a.Configurations = configs
		}
		tags, err := store.GetAgentTags(s.DB(), agentId)
		if err == nil && len(tags) > 0 {
			a.Tags = tags
		}
		if statuses, err := store.DeploymentStatuses(s.DB(), time.Now().UTC(), store.DefaultSilentAfter); err == nil {
			if d, ok := statuses[agentId]; ok {
				a.Deployment = d
			}
		} else {
			slog.Error("node: deployment status", "error", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(a)
	}
}
