package handlers

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
)

// agentAuditEntry is the JSON representation of an audit entry returned by
// the modification history of a node.
type agentAuditEntry struct {
	ID        int64  `json:"id"`
	UserEmail string `json:"user_email"`
	Action    string `json:"action"`
	Target    string `json:"target"`
	Details   string `json:"details"`
	IPAddress string `json:"ip_address"`
	CreatedAt string `json:"created_at"`
}

// maxAgentAuditEntries caps the number of rows returned by a node's history
// (the most recent ones).
const maxAgentAuditEntries = 100

// AgentAuditListHandler returns the modification history of an agent
// (GET /api/v1/agents/{id}/audit), from most recent to oldest.
//
// Restricted to admins (audit is sensitive information): the route is
// wrapped by adminOnly and auth.IsAdmin is also checked here. Entries
// are looked up by the node id, which appears in the audit message of the
// actions that concern it (preenroll, tag.set, tag.delete, trash, restore...).
func AgentAuditListHandler(w http.ResponseWriter, r *http.Request) {
	agentId := r.PathValue("id")
	database := db.Shared()
	if !auth.IsAdmin(r, database) {
		http.Error(w, "Forbidden: admin only", http.StatusForbidden)
		return
	}
	if agentId == "" {
		http.Error(w, "Agent id required", http.StatusBadRequest)
		return
	}

	like := "%" + strings.ToLower(agentId) + "%"
	var query string
	var args []interface{}
	if global.AppConfig.Database.Driver == "mssql" || global.AppConfig.Database.Driver == "sqlserver" {
		query = `SELECT id, user_email, action, target, details, ip_address, created_at
			FROM audit WHERE LOWER(COALESCE(details, '')) LIKE ?
			ORDER BY created_at DESC OFFSET 0 ROWS FETCH NEXT ? ROWS ONLY`
		args = []interface{}{like, maxAgentAuditEntries}
	} else {
		query = `SELECT id, user_email, action, target, details, ip_address, created_at
			FROM audit WHERE LOWER(COALESCE(details, '')) LIKE ?
			ORDER BY created_at DESC LIMIT ?`
		args = []interface{}{like, maxAgentAuditEntries}
	}

	rows, err := database.Query(query, args...)
	if err != nil {
		http.Error(w, "DB query error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	items := make([]agentAuditEntry, 0)
	for rows.Next() {
		var e agentAuditEntry
		if err := rows.Scan(&e.ID, &e.UserEmail, &e.Action, &e.Target, &e.Details, &e.IPAddress, &e.CreatedAt); err == nil {
			items = append(items, e)
		}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(items)
}
