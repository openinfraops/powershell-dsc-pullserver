package handlers

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
)

// AgentRecompileHandler triggers the recompilation of an agent's
// configuration. Restricted to admins. The compilation runs in the background;
// the agent's needs_recompile flag is reset to 0 when it succeeds.
func AgentRecompileHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	agentId := r.PathValue("id")
	if agentId == "" {
		http.Error(w, "Missing agent ID", http.StatusBadRequest)
		return
	}
	database := db.Shared()
	if !auth.IsAdmin(r, database) {
		http.Error(w, "Forbidden: admin only", http.StatusForbidden)
		return
	}
	var nodeName string
	if err := database.QueryRow(`SELECT node_name FROM agents WHERE agent_id = ?`, agentId).Scan(&nodeName); err != nil || strings.TrimSpace(nodeName) == "" {
		http.Error(w, "Agent not found", http.StatusNotFound)
		return
	}
	triggerNodeRecompileAsync(agentId, nodeName)
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "recompile_triggered", "agent_id": agentId})
}
