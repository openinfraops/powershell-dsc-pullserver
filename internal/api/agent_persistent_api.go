package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/dsc"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/platform/logs"
	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"
)

// SetAgentPersistentHandler marks/unmarks a node as persistent (#87).
// PUT /api/v1/agents/{id}/persistent, JSON body {"persistent": true|false}.
// Admin only (filtered at the route level). The pool is injected at route
// registration (OPT6/F24).
func SetAgentPersistentHandler(dbConn *sql.DB) http.HandlerFunc {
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

		driver := config.Current.Database.Driver
		if err := store.SetAgentPersistent(database, driver, agentId, req.Persistent); err != nil {
			logs.Errorf("[API][PERSISTENT] Error setting persistent on %s: %v", agentId, err)
			http.Error(w, "DB update error", http.StatusInternalServerError)
			return
		}

		// Opening a re-registration window only makes sense for a persistent
		// node; if we unmark the node, we disable the window.
		if !req.Persistent {
			_ = store.CloseAgentReregistrationWindow(database, driver, agentId)
		}

		actor := currentUserEmail(r, database)
		ip := auth.ClientIP(r, config.Current.WebUI.TrustedProxies)
		_ = store.InsertAudit(database, driver, actor, "agent.persistent", "agent",
			fmt.Sprintf("Set persistent=%t for agent %s", req.Persistent, agentId), ip)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"agent_id": agentId, "persistent": req.Persistent})
	}
}

// ApproveReregistrationHandler accepts the re-registration that awaits approval
// (#87): the node takes the identity it presented. An optional body
// {"certificate_thumbprint": "..."} names the certificate being approved; the
// request is refused with 409 when another one was presented since. A node put on
// hold by an earlier version (state 'pending_reregistration') is released.
// POST /api/v1/agents/{id}/approve-reregistration. Admin only. The pool is
// injected at route registration (OPT6/F24).
func ApproveReregistrationHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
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

		pending, err := store.GetPendingReregistration(database, agentId)
		if err != nil {
			logs.Errorf("[API][APPROVE-REREG] Error reading the request of %s: %v", agentId, err)
			http.Error(w, "DB read error", http.StatusInternalServerError)
			return
		}
		if pending != nil {
			var ok bool
			if agentId, ok = applyPendingReregistration(w, r, database, pending); !ok {
				return
			}
		}

		var pendingCount int
		if err := database.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = ? AND deleted_at IS NULL AND LOWER(COALESCE(state, '')) = 'pending_reregistration'`, agentId).Scan(&pendingCount); pending == nil && (err != nil || pendingCount == 0) {
			http.Error(w, "Agent not found or not awaiting re-registration", http.StatusNotFound)
			return
		}

		driver := config.Current.Database.Driver
		// Switches back to the normal processing state; the configuration will be
		// recalculated and served again.
		if err := store.SetAgentState(database, driver, agentId, "pending_apply"); err != nil {
			logs.Errorf("[API][APPROVE-REREG] Error clearing pending_reregistration on %s: %v", agentId, err)
			http.Error(w, "DB update error", http.StatusInternalServerError)
			return
		}
		if _, err := database.Exec(`UPDATE agents SET config_apply_state = 'pending', config_apply_checked_at = ? WHERE agent_id = ?`, store.NowValue(driver), agentId); err != nil {
			logs.Errorf("[API][APPROVE-REREG] Error marking pending configuration on %s: %v", agentId, err)
		}
		if _, err := database.Exec(`UPDATE agents SET needs_recompile = 1 WHERE agent_id = ?`, agentId); err != nil {
			logs.Errorf("[API][APPROVE-REREG] Error marking needs_recompile on %s: %v", agentId, err)
		}
		_ = store.CloseAgentReregistrationWindow(database, driver, agentId)

		var nodeName string
		found, err := store.QueryOptional(database.QueryRow(`SELECT node_name FROM agents WHERE agent_id = ?`, agentId), &nodeName)
		if err != nil {
			logs.Errorf("[API][APPROVE-REREG] Error reading node_name for %s: %v", agentId, err)
			http.Error(w, "DB read error", http.StatusInternalServerError)
			return
		}
		if found {
			if !dsc.RecompileForCertificateAsync(database, agentId) {
				dsc.TriggerNodeRecompileAsync(database, agentId, nodeName)
			}
		} else {
			logs.Warnf("[API][APPROVE-REREG] agent %s no longer present; skipping recompile", agentId)
		}

		actor := currentUserEmail(r, database)
		ip := auth.ClientIP(r, config.Current.WebUI.TrustedProxies)
		_ = store.InsertAudit(database, driver, actor, "agent.approve_reregistration", "agent",
			fmt.Sprintf("Approved re-registration of agent %s (node_name=%s)", agentId, nodeName), ip)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"agent_id": agentId, "status": "approved"})
	}
}

// applyPendingReregistration checks that the request is still the one the
// administrator saw, then applies it. It returns the agent id of the node, which
// changes when the node registered again by name.
func applyPendingReregistration(w http.ResponseWriter, r *http.Request, database *sql.DB, pending *store.PendingReregistration) (string, bool) {
	var req struct {
		CertificateThumbprint string `json:"certificate_thumbprint"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		http.Error(w, "Invalid payload", http.StatusBadRequest)
		return "", false
	}
	if req.CertificateThumbprint != "" && !strings.EqualFold(req.CertificateThumbprint, pending.Thumbprint) {
		http.Error(w, "The node has presented another certificate since: reload the page and check it", http.StatusConflict)
		return "", false
	}
	agentID, err := dsc.ApplyPendingReregistration(database, config.Current.Database.Driver, pending)
	if err != nil {
		logs.Errorf("[API][APPROVE-REREG] Error applying the request of %s: %v", pending.AgentID, err)
		http.Error(w, "DB update error", http.StatusInternalServerError)
		return "", false
	}
	return agentID, true
}

// RejectReregistrationHandler discards the re-registration that awaits approval.
// The node keeps its current identity.
// POST /api/v1/agents/{id}/reject-reregistration. Admin only.
func RejectReregistrationHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !auth.IsAdmin(r, dbConn) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}
		agentID := r.PathValue("id")
		pending, err := store.GetPendingReregistration(dbConn, agentID)
		if err != nil {
			logs.Errorf("[API][REJECT-REREG] Error reading the request of %s: %v", agentID, err)
			http.Error(w, "DB read error", http.StatusInternalServerError)
			return
		}
		if pending == nil {
			http.Error(w, "No re-registration awaits approval", http.StatusNotFound)
			return
		}
		if err := store.DeletePendingReregistration(dbConn, agentID); err != nil {
			logs.Errorf("[API][REJECT-REREG] Error discarding the request of %s: %v", agentID, err)
			http.Error(w, "DB update error", http.StatusInternalServerError)
			return
		}
		_ = store.InsertAudit(dbConn, config.Current.Database.Driver, currentUserEmail(r, dbConn), "agent.reject_reregistration", "agent",
			fmt.Sprintf("Rejected re-registration of agent %s (node_name=%s, certificate_thumbprint=%s, ip=%s)", agentID, pending.NodeName, pending.Thumbprint, pending.IP),
			auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
		writeJSON(w, map[string]interface{}{"agent_id": agentID, "status": "rejected"})
	}
}

// SetReregistrationWindowHandler opens a time window for re-registration of a
// persistent node (#87, window mode).
// POST /api/v1/agents/{id}/reregistration-window, JSON body
// {"hours": 4} (duration from now) or {"until": "RFC3339"} (bound).
// Admin only. The pool is injected at route registration (OPT6/F24).
func SetReregistrationWindowHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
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
		// The re-registration window is only honored in "window" mode (the mode gate
		// for a persistent node is dsc_settings.reregistration_mode). Opening a window
		// under any other mode would silently have no effect and mislead the
		// operator, so we refuse the request.
		settings, sErr := store.GetDscSettings(database)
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

		driver := config.Current.Database.Driver
		if err := store.OpenAgentReregistrationWindow(database, driver, agentId, until); err != nil {
			logs.Errorf("[API][REREG-WINDOW] Error opening window on %s: %v", agentId, err)
			http.Error(w, "DB update error", http.StatusInternalServerError)
			return
		}

		actor := currentUserEmail(r, database)
		ip := auth.ClientIP(r, config.Current.WebUI.TrustedProxies)
		_ = store.InsertAudit(database, driver, actor, "agent.reregistration_window", "agent",
			fmt.Sprintf("Opened re-registration window for agent %s until %s", agentId, until.UTC().Format(time.RFC3339)), ip)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"agent_id": agentId, "until": until.UTC().Format(time.RFC3339)})
	}
}
