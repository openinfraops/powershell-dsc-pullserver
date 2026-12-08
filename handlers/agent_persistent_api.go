package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/logs"
)

// SetAgentPersistentHandler marks/unmarks a node as persistent (#87).
// PUT /api/v1/agents/{id}/persistent, JSON body {"persistent": true|false}.
// Admin only (filtered at the route level).
func SetAgentPersistentHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	database := db.Shared()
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
		Persistent bool `json:"persistent"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	var exists int
	if err := database.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = ? AND deleted_at IS NULL`, agentId).Scan(&exists); err != nil || exists == 0 {
		http.Error(w, "Agent not found", http.StatusNotFound)
		return
	}

	driver := global.AppConfig.Database.Driver
	if err := db.SetAgentPersistent(database, driver, agentId, req.Persistent); err != nil {
		logs.WriteLogFile(fmt.Sprintf("ERROR [API][PERSISTENT] Error setting persistent on %s: %v", agentId, err))
		http.Error(w, "DB update error", http.StatusInternalServerError)
		return
	}

	// Opening a re-registration window only makes sense for a persistent
	// node; if we unmark the node, we disable the window.
	if !req.Persistent {
		_ = db.CloseAgentReregistrationWindow(database, driver, agentId)
	}

	actor := currentUserEmail(r, database)
	ip := auth.ClientIP(r, global.AppConfig.WebUI.TrustedProxies)
	_ = db.InsertAudit(database, driver, actor, "agent.persistent", "agent",
		fmt.Sprintf("Set persistent=%t for agent %s", req.Persistent, agentId), ip)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"agent_id": agentId, "persistent": req.Persistent})
}

// ApproveReregistrationHandler clears the 'pending_reregistration' state of a
// persistent node after admin approval (#87). The configuration is served again.
// POST /api/v1/agents/{id}/approve-reregistration. Admin only.
func ApproveReregistrationHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	database := db.Shared()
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

	var pendingCount int
	if err := database.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = ? AND deleted_at IS NULL AND LOWER(COALESCE(state, '')) = 'pending_reregistration'`, agentId).Scan(&pendingCount); err != nil || pendingCount == 0 {
		http.Error(w, "Agent not found or not awaiting re-registration", http.StatusNotFound)
		return
	}

	driver := global.AppConfig.Database.Driver
	// Switches back to the normal processing state; the configuration will be
	// recalculated and served again.
	if err := db.SetAgentState(database, driver, agentId, "pending_apply"); err != nil {
		logs.WriteLogFile(fmt.Sprintf("ERROR [API][APPROVE-REREG] Error clearing pending_reregistration on %s: %v", agentId, err))
		http.Error(w, "DB update error", http.StatusInternalServerError)
		return
	}
	if _, err := database.Exec(`UPDATE agents SET needs_recompile = 1 WHERE agent_id = ?`, agentId); err != nil {
		logs.WriteLogFile(fmt.Sprintf("ERROR [API][APPROVE-REREG] Error marking needs_recompile on %s: %v", agentId, err))
	}
	_ = db.CloseAgentReregistrationWindow(database, driver, agentId)

	var nodeName string
	_ = database.QueryRow(`SELECT node_name FROM agents WHERE agent_id = ?`, agentId).Scan(&nodeName)
	triggerNodeRecompileAsync(agentId, nodeName)

	actor := currentUserEmail(r, database)
	ip := auth.ClientIP(r, global.AppConfig.WebUI.TrustedProxies)
	_ = db.InsertAudit(database, driver, actor, "agent.approve_reregistration", "agent",
		fmt.Sprintf("Approved re-registration of persistent agent %s (node_name=%s)", agentId, nodeName), ip)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"agent_id": agentId, "status": "approved"})
}

// SetReregistrationWindowHandler opens a time window for re-registration of a
// persistent node (#87, window mode).
// POST /api/v1/agents/{id}/reregistration-window, JSON body
// {"hours": 4} (duration from now) or {"until": "RFC3339"} (bound).
// Admin only.
func SetReregistrationWindowHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	database := db.Shared()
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
	// The re-registration window is only honored in "window" mode (the mode gate
	// for a persistent node is dsc_settings.reregistration_mode). Opening a window
	// under any other mode would silently have no effect and mislead the
	// operator, so we refuse the request.
	settings, sErr := db.GetDscSettings(database)
	if sErr == nil && !strings.EqualFold(strings.TrimSpace(settings.ReregistrationMode), "window") {
		http.Error(w, "Opening a re-registration window requires reregistration_mode=window (see DSC settings)", http.StatusBadRequest)
		return
	}
	var req struct {
		Hours int    `json:"hours"`
		Until string `json:"until"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	var exists int
	if err := database.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = ? AND deleted_at IS NULL`, agentId).Scan(&exists); err != nil || exists == 0 {
		http.Error(w, "Agent not found", http.StatusNotFound)
		return
	}

	var until time.Time
	switch {
	case strings.TrimSpace(req.Until) != "":
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(req.Until))
		if err != nil {
			http.Error(w, "until must be RFC3339", http.StatusBadRequest)
			return
		}
		until = t
	case req.Hours > 0:
		until = time.Now().UTC().Add(time.Duration(req.Hours) * time.Hour)
	default:
		http.Error(w, "hours (> 0) or until (RFC3339) required", http.StatusBadRequest)
		return
	}

	driver := global.AppConfig.Database.Driver
	if err := db.OpenAgentReregistrationWindow(database, driver, agentId, until); err != nil {
		logs.WriteLogFile(fmt.Sprintf("ERROR [API][REREG-WINDOW] Error opening window on %s: %v", agentId, err))
		http.Error(w, "DB update error", http.StatusInternalServerError)
		return
	}

	actor := currentUserEmail(r, database)
	ip := auth.ClientIP(r, global.AppConfig.WebUI.TrustedProxies)
	_ = db.InsertAudit(database, driver, actor, "agent.reregistration_window", "agent",
		fmt.Sprintf("Opened re-registration window for agent %s until %s", agentId, until.UTC().Format(time.RFC3339)), ip)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"agent_id": agentId, "until": until.UTC().Format(time.RFC3339)})
}
