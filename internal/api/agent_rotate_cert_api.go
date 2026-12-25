package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/platform/logs"
	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"
)

// AgentRotateCertificateHandler forces the renewal of a node's certificate
// "ASAP": it raises the agents.force_cert_rotation flag, which causes the
// DSC-certificateRotation: True header to be emitted on the node's next pull
// (even outside the renewal window and even if the global activation in the
// database is off — an explicit admin request takes precedence).
//
// POST  -> raises the flag (request renewal).
// DELETE -> clears the flag (cancel the request).
//
// Restricted to admins. The flag is raised automatically once the node has
// actually renewed (CertificateRotation or re-registration).
func AgentRotateCertificateHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost && r.Method != http.MethodDelete {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		agentId := r.PathValue("id")
		if agentId == "" {
			http.Error(w, "Missing agent ID", http.StatusBadRequest)
			return
		}
		database := dbConn
		if !auth.IsAdmin(r, database) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}

		// Read the current state so the audit records the before/after value
		// (gap #4 of #95). A read failure must not silently record 0 as the
		// "before" value, so fail closed.
		var current int
		found, err := store.QueryOptional(database.QueryRow(`SELECT CAST(force_cert_rotation AS INT) FROM agents WHERE agent_id = ?`, agentId), &current)
		if err != nil {
			logs.Errorf("[API][ROTATE-CERT] Error reading rotation flag for %s: %v", agentId, err)
			http.Error(w, "DB read error", http.StatusInternalServerError)
			return
		}
		if !found {
			current = 0 // agent absent; the UPDATE below reports 404
		}

		value := 0
		if r.Method == http.MethodPost {
			value = 1
		}
		result, err := database.Exec(`UPDATE agents SET force_cert_rotation = ? WHERE agent_id = ?`, value, agentId)
		if err != nil {
			http.Error(w, "Failed to update certificate rotation flag", http.StatusInternalServerError)
			return
		}
		if n, _ := result.RowsAffected(); n == 0 {
			http.Error(w, "Agent not found", http.StatusNotFound)
			return
		}

		status := "renewal_requested"
		if value == 0 {
			status = "renewal_cancelled"
		}
		before := fmt.Sprintf("%d", current)
		after := fmt.Sprintf("%d", value)
		// Audit the admin-initiated forced certificate rotation (gap #4 of #95).
		_ = store.InsertAuditBeforeAfter(database, config.Current.Database.Driver, currentUserEmail(r, database),
			"agent.cert_rotation", "agent",
			fmt.Sprintf("Forced certificate rotation for agent %s: %s (force_cert_rotation %s -> %s)", agentId, status, before, after),
			before, after, auth.ClientIP(r, config.Current.WebUI.TrustedProxies))

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"status": status, "agent_id": agentId, "force_cert_rotation": value == 1})
	}
}
