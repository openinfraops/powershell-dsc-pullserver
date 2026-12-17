package handlers

import (
	"encoding/json"
	"fmt"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
	"net/http"
)

// AgentConfigsAPIHandlerPostDelete handles POST (add) and DELETE (remove) on /api/v1/agents/{id}/configs
func AgentConfigsAPIHandlerPostDelete(w http.ResponseWriter, r *http.Request) {
	agentId := r.PathValue("id")
	if agentId == "" {
		http.Error(w, "Missing agent ID", http.StatusBadRequest)
		return
	}

	database := db.Shared()
	if database == nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	// Admin only: this link decides which configuration a node downloads and
	// applies as SYSTEM, so a low-privileged user must not be able to assign or
	// remove configurations on any node. (The route only authenticates; it does
	// not authorize, hence the explicit check below, matching the other mutating
	// handlers.)
	if !auth.IsAdmin(r, database) {
		http.Error(w, "Forbidden: admin only", http.StatusForbidden)
		return
	}

	driver := global.AppConfig.Database.Driver
	actor := currentUserEmail(r, database)
	ip := auth.ClientIP(r, global.AppConfig.WebUI.TrustedProxies)

	switch r.Method {
	case http.MethodPost, http.MethodDelete:
		if r.Method == http.MethodPost {
			var req struct {
				ConfigurationName string `json:"configuration_name"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ConfigurationName == "" {
				http.Error(w, "Missing or invalid configuration name", http.StatusBadRequest)
				return
			}
			// Bump the config revision BEFORE the write: an assignment change can
			// alter the config a ring member is bound to, so any persisted open
			// gate decision must be invalidated (R10). A bump that fails is a
			// no-op (fail-closed; the monitor refreshes next tick). Bumping first
			// means a failed write leaves a harmless spurious bump (fail-closed),
			// never a committed change without an invalidating bump.
			_, _ = db.BumpConfigRevision(database)
			if driver == "sqlite" {
				_, err := database.Exec(`INSERT OR REPLACE INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`, agentId, req.ConfigurationName)
				if err != nil {
					http.Error(w, "Error inserting config", http.StatusInternalServerError)
					return
				}
			} else {
				_, err := database.Exec(`IF NOT EXISTS (SELECT 1 FROM agent_configurations WHERE agent_id = ? AND configuration_name = ?) INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`, agentId, req.ConfigurationName, agentId, req.ConfigurationName)
				if err != nil {
					http.Error(w, "Error inserting config", http.StatusInternalServerError)
					return
				}
			}
			_ = db.InsertAudit(database, driver, actor, "agent.configuration.assign", "agent",
				fmt.Sprintf("Assigned configuration %q to agent %s", req.ConfigurationName, agentId), ip)
			w.WriteHeader(http.StatusCreated)
		} else {
			var req struct {
				ConfigurationName string `json:"configuration_name"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ConfigurationName == "" {
				http.Error(w, "Missing or invalid configuration name", http.StatusBadRequest)
				return
			}
			// See the POST branch: bump the config revision before the write.
			_, _ = db.BumpConfigRevision(database)
			_, err := database.Exec(`DELETE FROM agent_configurations WHERE agent_id = ? AND configuration_name = ?`, agentId, req.ConfigurationName)
			if err != nil {
				http.Error(w, "Error deleting config", http.StatusInternalServerError)
				return
			}
			_ = db.InsertAudit(database, driver, actor, "agent.configuration.unassign", "agent",
				fmt.Sprintf("Removed configuration %q from agent %s", req.ConfigurationName, agentId), ip)
			w.WriteHeader(http.StatusNoContent)
		}
	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}
