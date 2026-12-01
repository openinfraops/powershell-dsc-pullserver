package handlers

import (
	"encoding/json"
	"net/http"

	"go-dsc-pull/internal/auth"
	"go-dsc-pull/internal/db"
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
func AgentRotateCertificateHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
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
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"status": status, "agent_id": agentId, "force_cert_rotation": value == 1})
}
