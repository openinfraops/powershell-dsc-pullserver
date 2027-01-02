package api

import (
	"encoding/json"
	"net/http"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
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
// (GET /api/v1/agents/{id}/audit), from most recent to oldest. The store is
// injected at route registration (OPT6/F24).
//
// Restricted to admins (audit is sensitive information): the route is
// wrapped by adminOnly and auth.IsAdmin is also checked here. Entries
// are looked up by the node id, which appears in the audit message of the
// actions that concern it (preenroll, tag.set, tag.delete, trash, restore..).
func AgentAuditListHandler(s *store.AuditStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		agentId := r.PathValue("id")
		if !auth.IsAdmin(r, s.DB()) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}
		if agentId == "" {
			http.Error(w, "Agent id required", http.StatusBadRequest)
			return
		}

		rows, err := s.AgentAudit(agentId, maxAgentAuditEntries)
		if err != nil {
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}

		items := make([]agentAuditEntry, 0, len(rows))
		for _, a := range rows {
			items = append(items, agentAuditEntry{
				ID:        a.ID,
				UserEmail: a.UserEmail,
				Action:    a.Action,
				Target:    a.Target,
				Details:   a.Details,
				IPAddress: a.IPAddress,
				CreatedAt: a.CreatedAt,
			})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(items)
	}
}
