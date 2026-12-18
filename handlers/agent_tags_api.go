package handlers

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/logs"
	"io"
	"net/http"
)

// GET /api/v1/agents/{id}/tags : lists all key/value tags of an agent
func AgentTagsListHandler(w http.ResponseWriter, r *http.Request) {
	agentId := r.PathValue("id")
	database := db.Shared()
	tags, err := db.GetAgentTags(database, agentId)
	if err != nil {
		logs.WriteLogFile("AgentTagsListHandler: DB query error: " + err.Error())
		http.Error(w, "DB query error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(tags)
}

// PUT /api/v1/agents/{id}/tags : adds a value to a key tag for an agent
func AgentTagsSetHandler(w http.ResponseWriter, r *http.Request) {
	agentId := r.PathValue("id")
	database := db.Shared()
	if !auth.IsAdmin(r, database) {
		http.Error(w, "Forbidden: admin only", http.StatusForbidden)
		return
	}
	var req struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Key == "" || req.Value == "" {
		if err != nil {
			logs.WriteLogFile("AgentTagsSetHandler: Invalid key/value: " + err.Error())
		} else {
			logs.WriteLogFile("AgentTagsSetHandler: Invalid key/value: missing key or value")
		}
		http.Error(w, "Invalid key/value", http.StatusBadRequest)
		return
	}
	// Capture the previous values of this tag key so the audit records the
	// before/after state, with emphasis on the "environment" tag.
	prev := tagValuesForAudit(database, agentId, req.Key)
	// Resolve the node's current group before the change, so a group move
	// triggered by the tag change can be detected afterwards.
	before, _ := db.ResolveAgentGroup(database, agentId)
	beforeQuarantined := db.IsAgentQuarantined(database, agentId)
	if err := db.SetAgentTag(database, global.AppConfig.Database.Driver, agentId, req.Key, req.Value); err != nil {
		logs.WriteLogFile("AgentTagsSetHandler: DB update error: " + err.Error())
		http.Error(w, "DB update error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	// R16 — refresh the node's membership/quarantine state immediately, so a tag
	// add lifts quarantine (and a delete re-quarantines) without waiting for the
	// rollout monitor. The monitor stops when the global switch is off, so on a
	// non-rollout install a freshly-enrolled node would otherwise be permanently
	// stuck. This is the same refresh the force path already uses.
	_ = db.RefreshAgentMembershipCache(database, agentId)
	// A tag change makes the node's configuration stale.
	_, _ = database.Exec(`UPDATE agents SET needs_recompile = 1 WHERE agent_id = ?`, agentId)
	_ = db.InsertAuditBeforeAfter(database, global.AppConfig.Database.Driver, currentUserEmail(r, database),
		"tag.set", "agent",
		fmt.Sprintf("Set tag %s=%s on agent %s (previous: %s)", req.Key, req.Value, agentId, prev),
		prev, req.Value, auth.ClientIP(r, global.AppConfig.WebUI.TrustedProxies))
	detectAgentGroupMove(database, agentId, currentUserEmail(r, database), auth.ClientIP(r, global.AppConfig.WebUI.TrustedProxies), "tag.set", before)
	releaseNodeAfterTagChange(database, agentId, beforeQuarantined)
	w.WriteHeader(http.StatusNoContent)
}

// DELETE /api/v1/agents/{id}/tags : removes a specific tag value (key/value) or all tags
func AgentTagsDeleteHandler(w http.ResponseWriter, r *http.Request) {
	agentId := r.PathValue("id")
	database := db.Shared()
	if !auth.IsAdmin(r, database) {
		http.Error(w, "Forbidden: admin only", http.StatusForbidden)
		return
	}
	key := r.URL.Query().Get("key")
	value := r.URL.Query().Get("value")

	if key == "" || value == "" {
		var req struct {
			Key   string `json:"key"`
			Value string `json:"value"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err == nil {
			key = req.Key
			value = req.Value
		} else if err != io.EOF {
			logs.WriteLogFile("AgentTagsDeleteHandler: Invalid payload: " + err.Error())
			http.Error(w, "Invalid key/value", http.StatusBadRequest)
			return
		}
	}

	if key != "" || value != "" {
		if key == "" || value == "" {
			logs.WriteLogFile("AgentTagsDeleteHandler: Invalid key/value: missing key or value")
			http.Error(w, "Invalid key/value", http.StatusBadRequest)
			return
		}
		prev := tagValuesForAudit(database, agentId, key)
		before, _ := db.ResolveAgentGroup(database, agentId)
		beforeQuarantined := db.IsAgentQuarantined(database, agentId)
		if err := db.DeleteAgentTag(database, agentId, key, value); err != nil {
			logs.WriteLogFile("AgentTagsDeleteHandler: DB delete error: " + err.Error())
			http.Error(w, "DB update error: "+err.Error(), http.StatusInternalServerError)
			return
		}
		// R16 — refresh membership immediately (see AgentTagsSetHandler).
		_ = db.RefreshAgentMembershipCache(database, agentId)
		_, _ = database.Exec(`UPDATE agents SET needs_recompile = 1 WHERE agent_id = ?`, agentId)
		_ = db.InsertAuditBeforeAfter(database, global.AppConfig.Database.Driver, currentUserEmail(r, database),
			"tag.delete", "agent",
			fmt.Sprintf("Delete tag %s=%s on agent %s (previous: %s)", key, value, agentId, prev),
			prev, "(removed)", auth.ClientIP(r, global.AppConfig.WebUI.TrustedProxies))
		detectAgentGroupMove(database, agentId, currentUserEmail(r, database), auth.ClientIP(r, global.AppConfig.WebUI.TrustedProxies), "tag.delete", before)
		releaseNodeAfterTagChange(database, agentId, beforeQuarantined)
	} else {
		prev := allTagsForAudit(database, agentId)
		before, _ := db.ResolveAgentGroup(database, agentId)
		beforeQuarantined := db.IsAgentQuarantined(database, agentId)
		if err := db.DeleteAllAgentTags(database, agentId); err != nil {
			logs.WriteLogFile("AgentTagsDeleteHandler: DB delete-all error: " + err.Error())
			http.Error(w, "DB update error: "+err.Error(), http.StatusInternalServerError)
			return
		}
		// R16 — refresh membership immediately (see AgentTagsSetHandler).
		_ = db.RefreshAgentMembershipCache(database, agentId)
		_, _ = database.Exec(`UPDATE agents SET needs_recompile = 1 WHERE agent_id = ?`, agentId)
		_ = db.InsertAuditBeforeAfter(database, global.AppConfig.Database.Driver, currentUserEmail(r, database),
			"tag.delete", "agent",
			fmt.Sprintf("Delete all tags on agent %s (previous: %s)", agentId, prev),
			prev, "(removed)", auth.ClientIP(r, global.AppConfig.WebUI.TrustedProxies))
		detectAgentGroupMove(database, agentId, currentUserEmail(r, database), auth.ClientIP(r, global.AppConfig.WebUI.TrustedProxies), "tag.delete", before)
		releaseNodeAfterTagChange(database, agentId, beforeQuarantined)
	}
	w.WriteHeader(http.StatusNoContent)
}

// releaseNodeAfterTagChange triggers an async recompile when a tag change released
// a node from quarantine (R16). A node that was quarantined (no tag) and now
// carries at least one tag must be recompiled before it can be served;
// needs_recompile is already set to 1 by the caller, but there is no background
// consumer of that flag, so the recompile has to be fired explicitly — exactly as
// the force path (groups_api.go) and the group-rule paths already do. If the node
// is still quarantined afterwards (e.g. delete-all removed its last tag) nothing
// is compiled: it is not served.
func releaseNodeAfterTagChange(database *sql.DB, agentId string, wasQuarantined bool) {
	if !wasQuarantined {
		return
	}
	if db.IsAgentQuarantined(database, agentId) {
		return
	}
	var nodeName string
	_ = database.QueryRow(`SELECT COALESCE(node_name, '') FROM agents WHERE agent_id = ?`, agentId).Scan(&nodeName)
	triggerNodeRecompileAsync(agentId, nodeName)
}
