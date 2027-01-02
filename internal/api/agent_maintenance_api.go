package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// SetAgentMaintenanceHandler enters or exits maintenance for a node.
// PUT /api/v1/agents/{id}/maintenance, JSON body {"maintenance": true|false,
// "reason": "..."}. Admin only (filtered at the route level).
//
// A node in maintenance keeps its currently applied configuration but is never
// assigned a new/updated one (GetDscAction answers OK), so the node is frozen.
func SetAgentMaintenanceHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		database := dbConn
		if database == nil {
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		if !auth.IsAdmin(r, database) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}
		agentId := r.PathValue("id")
		if agentId == "" {
			http.Error(w, "Missing agent ID", http.StatusBadRequest)
			return
		}
		var req struct {
			Maintenance bool   `json:"maintenance"`
			Reason      string `json:"reason"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Invalid JSON", http.StatusBadRequest)
			return
		}
		// Entering maintenance requires a reason so the freeze is reviewable.
		if req.Maintenance && strings.TrimSpace(req.Reason) == "" {
			http.Error(w, "reason is required when entering maintenance", http.StatusBadRequest)
			return
		}

		var exists int
		if err := database.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = ? AND deleted_at IS NULL`, agentId).Scan(&exists); err != nil || exists == 0 {
			http.Error(w, "Agent not found", http.StatusNotFound)
			return
		}

		// Capture the current state for the audit before/after. A read failure
		// must not silently record a wrong "before" value, so fail closed.
		var wasMaintenance bool
		var prevReason, prevSince *string
		found, err := store.QueryOptional(database.QueryRow(`SELECT maintenance, maintenance_reason, maintenance_since FROM agents WHERE agent_id = ?`, agentId), &wasMaintenance, &prevReason, &prevSince)
		if err != nil {
			logs.Errorf("[API][MAINTENANCE] Error reading maintenance state for %s: %v", agentId, err)
			http.Error(w, "DB read error", http.StatusInternalServerError)
			return
		}
		if !found {
			http.Error(w, "Agent not found", http.StatusNotFound)
			return
		}

		driver := config.Current.Database.Driver
		if err := store.SetAgentMaintenance(database, driver, agentId, req.Maintenance, req.Reason); err != nil {
			logs.Errorf("[API][MAINTENANCE] Error setting maintenance on %s: %v", agentId, err)
			http.Error(w, "DB update error", http.StatusInternalServerError)
			return
		}
		if wasMaintenance != req.Maintenance && store.RolloutEnabled(database) {
			// The nodes that count in the ring changed: do not wait for the monitor (#52).
			store.RequestRolloutRefresh(database, driver)
		}

		actor := currentUserEmail(r, database)
		ip := auth.ClientIP(r, config.Current.WebUI.TrustedProxies)
		action := "agent.maintenance.enter"
		if !req.Maintenance {
			action = "agent.maintenance.exit"
		}
		before := fmt.Sprintf("maintenance=%t", wasMaintenance)
		after := fmt.Sprintf("maintenance=%t", req.Maintenance)
		if !wasMaintenance {
			before = "maintenance=false"
		}
		_ = store.InsertAuditBeforeAfter(database, driver, actor, action, "agent",
			fmt.Sprintf("Set maintenance=%t for agent %s (reason=%q)", req.Maintenance, agentId, req.Reason),
			before, after, ip)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"agent_id":    agentId,
			"maintenance": req.Maintenance,
			"reason":      req.Reason,
		})
	}
}
