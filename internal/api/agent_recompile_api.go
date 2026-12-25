package api

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/dsc"
	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"
)

// AgentRecompileHandler triggers the recompilation of an agent's
// configuration. Restricted to admins. The compilation runs in the background;
// the agent's needs_recompile flag is reset to 0 when it succeeds. The store is
// injected at route registration (OPT6/F24).
func AgentRecompileHandler(s *store.NodeStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		agentId := r.PathValue("id")
		if agentId == "" {
			http.Error(w, "Missing agent ID", http.StatusBadRequest)
			return
		}
		if !auth.IsAdmin(r, s.DB()) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}
		nodeName, found, err := s.NodeName(agentId)
		if err != nil || !found || strings.TrimSpace(nodeName) == "" {
			http.Error(w, "Agent not found", http.StatusNotFound)
			return
		}
		dsc.TriggerNodeRecompileAsync(s.DB(), agentId, nodeName)
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "recompile_triggered", "agent_id": agentId})
	}
}
