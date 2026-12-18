package handlers

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
)

// ---------------------------------------------------------------------------
// Groups
// ---------------------------------------------------------------------------

// GroupListHandler lists all deployment groups, with rule and member counts.
// GET /api/v1/groups (admin only)
func GroupListHandler(w http.ResponseWriter, r *http.Request) {
	database := db.Shared()
	if !auth.IsAdmin(r, database) {
		http.Error(w, "Forbidden: admin only", http.StatusForbidden)
		return
	}
	groups, err := db.ListGroups(database)
	if err != nil {
		logs.WriteLogFile("GroupListHandler: DB query error: " + err.Error())
		http.Error(w, "DB query error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, groups)
}

// GroupGetHandler returns a single group.
// GET /api/v1/groups/{id} (admin only)
func GroupGetHandler(w http.ResponseWriter, r *http.Request) {
	database := db.Shared()
	if !auth.IsAdmin(r, database) {
		http.Error(w, "Forbidden: admin only", http.StatusForbidden)
		return
	}
	id, ok := parseID(w, r, "id")
	if !ok {
		return
	}
	g, err := db.GetGroup(database, id)
	if err != nil {
		logs.WriteLogFile("GroupGetHandler: DB query error: " + err.Error())
		http.Error(w, "DB query error", http.StatusInternalServerError)
		return
	}
	if g == nil {
		http.Error(w, "Group not found", http.StatusNotFound)
		return
	}
	if rc, err := db.CountGroupRules(database, id); err == nil {
		g.RuleCount = rc
	}
	if mc, err := db.CountGroupMembers(database, id); err == nil {
		g.MemberCount = mc
	}
	writeJSON(w, g)
}

// GroupSyncHandler recomputes the group members (forced + auto), marks each
// member node for recompilation AND triggers the actual compilation in the
// background, so the nodes pick up the group's configuration.
// POST /api/v1/groups/{id}/sync (admin only)
func GroupSyncHandler(w http.ResponseWriter, r *http.Request) {
	database := db.Shared()
	if !auth.IsAdmin(r, database) {
		http.Error(w, "Forbidden: admin only", http.StatusForbidden)
		return
	}
	id, ok := parseID(w, r, "id")
	if !ok {
		return
	}
	members, err := db.ListGroupMembers(database, id)
	if err != nil {
		logs.WriteLogFile("GroupSyncHandler: DB query error: " + err.Error())
		http.Error(w, "DB query error", http.StatusInternalServerError)
		return
	}
	for _, m := range members {
		_, _ = database.Exec(`UPDATE agents SET needs_recompile = 1 WHERE agent_id = ?`, m.AgentID)
		// Trigger the actual compilation in the background (best-effort: the
		// node may be gone or compilation may be disabled — the flag is kept so
		// the node re-pulls on its next cycle regardless).
		triggerNodeRecompileAsync(m.AgentID, m.NodeName)
	}
	_ = db.InsertAudit(database, global.AppConfig.Database.Driver, currentUserEmail(r, database),
		"group.sync", "group", fmt.Sprintf("Requested configuration refresh for %d member nodes of group id=%d", len(members), id),
		auth.ClientIP(r, global.AppConfig.WebUI.TrustedProxies))
	writeJSON(w, map[string]interface{}{"synced": len(members)})
}

// GroupCreateHandler creates a deployment group.
// POST /api/v1/groups (admin only)
func GroupCreateHandler(w http.ResponseWriter, r *http.Request) {
	database := db.Shared()
	if !auth.IsAdmin(r, database) {
		http.Error(w, "Forbidden: admin only", http.StatusForbidden)
		return
	}
	var req struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Position    int    `json:"position"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Name == "" {
		if err != nil {
			logs.WriteLogFile("GroupCreateHandler: Invalid payload: " + err.Error())
		} else {
			logs.WriteLogFile("GroupCreateHandler: Invalid payload: missing name")
		}
		http.Error(w, "Invalid payload: name is required", http.StatusBadRequest)
		return
	}
	id, err := db.CreateGroup(database, req.Name, req.Description, req.Position)
	if err != nil {
		logs.WriteLogFile("GroupCreateHandler: DB insert error: " + err.Error())
		http.Error(w, "DB insert error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	_ = db.InsertAudit(database, global.AppConfig.Database.Driver, currentUserEmail(r, database),
		"group.create", "group", fmt.Sprintf("Created group %s (id=%d)", req.Name, id),
		auth.ClientIP(r, global.AppConfig.WebUI.TrustedProxies))
	writeJSON(w, map[string]interface{}{"id": id})
}

// GroupUpdateHandler updates a deployment group.
// PUT /api/v1/groups/{id} (admin only)
func GroupUpdateHandler(w http.ResponseWriter, r *http.Request) {
	database := db.Shared()
	if !auth.IsAdmin(r, database) {
		http.Error(w, "Forbidden: admin only", http.StatusForbidden)
		return
	}
	id, ok := parseID(w, r, "id")
	if !ok {
		return
	}
	var req struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Position    int    `json:"position"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Name == "" {
		if err != nil {
			logs.WriteLogFile("GroupUpdateHandler: Invalid payload: " + err.Error())
		} else {
			logs.WriteLogFile("GroupUpdateHandler: Invalid payload: missing name")
		}
		http.Error(w, "Invalid payload: name is required", http.StatusBadRequest)
		return
	}
	if err := db.UpdateGroup(database, id, req.Name, req.Description, req.Position); err != nil {
		logs.WriteLogFile("GroupUpdateHandler: DB update error: " + err.Error())
		http.Error(w, "DB update error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	_ = db.InsertAudit(database, global.AppConfig.Database.Driver, currentUserEmail(r, database),
		"group.update", "group", fmt.Sprintf("Updated group %s (id=%d)", req.Name, id),
		auth.ClientIP(r, global.AppConfig.WebUI.TrustedProxies))
	w.WriteHeader(http.StatusNoContent)
}

// GroupDeleteHandler deletes a group and its rules/assignments.
// DELETE /api/v1/groups/{id} (admin only)
func GroupDeleteHandler(w http.ResponseWriter, r *http.Request) {
	database := db.Shared()
	if !auth.IsAdmin(r, database) {
		http.Error(w, "Forbidden: admin only", http.StatusForbidden)
		return
	}
	id, ok := parseID(w, r, "id")
	if !ok {
		return
	}
	g, err := db.GetGroup(database, id)
	if err != nil {
		logs.WriteLogFile("GroupDeleteHandler: DB query error: " + err.Error())
		http.Error(w, "DB query error", http.StatusInternalServerError)
		return
	}
	if g == nil {
		http.Error(w, "Group not found", http.StatusNotFound)
		return
	}
	if err := db.DeleteGroup(database, id); err != nil {
		logs.WriteLogFile("GroupDeleteHandler: DB delete error: " + err.Error())
		http.Error(w, "DB delete error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	_ = db.InsertAudit(database, global.AppConfig.Database.Driver, currentUserEmail(r, database),
		"group.delete", "group", fmt.Sprintf("Deleted group %s (id=%d)", g.Name, id),
		auth.ClientIP(r, global.AppConfig.WebUI.TrustedProxies))
	w.WriteHeader(http.StatusNoContent)
}

// GroupMembersListHandler lists the nodes that are members of a group (forced +
// auto, deduplicated).
// GET /api/v1/groups/{id}/members (admin only)
func GroupMembersListHandler(w http.ResponseWriter, r *http.Request) {
	database := db.Shared()
	if !auth.IsAdmin(r, database) {
		http.Error(w, "Forbidden: admin only", http.StatusForbidden)
		return
	}
	id, ok := parseID(w, r, "id")
	if !ok {
		return
	}
	members, err := db.ListGroupMembers(database, id)
	if err != nil {
		logs.WriteLogFile("GroupMembersListHandler: DB query error: " + err.Error())
		http.Error(w, "DB query error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, members)
}

// OrphanedGroupGetHandler returns the built-in, virtual "Orphaned" group
// (id=0). It holds every node whose effective group is nil and is not
// deletable/editable.
// GET /api/v1/groups/orphaned (admin only)
func OrphanedGroupGetHandler(w http.ResponseWriter, r *http.Request) {
	database := db.Shared()
	if !auth.IsAdmin(r, database) {
		http.Error(w, "Forbidden: admin only", http.StatusForbidden)
		return
	}
	g, err := db.OrphanedGroup(database)
	if err != nil {
		logs.WriteLogFile("OrphanedGroupGetHandler: DB query error: " + err.Error())
		http.Error(w, "DB query error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, g)
}

// OrphanedMembersListHandler lists the nodes whose effective group is nil
// (members of the built-in "Orphaned" group).
// GET /api/v1/groups/orphaned/members (admin only)
func OrphanedMembersListHandler(w http.ResponseWriter, r *http.Request) {
	database := db.Shared()
	if !auth.IsAdmin(r, database) {
		http.Error(w, "Forbidden: admin only", http.StatusForbidden)
		return
	}
	members, err := db.ListOrphanedAgents(database)
	if err != nil {
		logs.WriteLogFile("OrphanedMembersListHandler: DB query error: " + err.Error())
		http.Error(w, "DB query error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, members)
}

// ---------------------------------------------------------------------------
// Group rules
// ---------------------------------------------------------------------------

// GroupRulesListHandler lists the membership rules of a group.
// GET /api/v1/groups/{id}/rules (admin only)
func GroupRulesListHandler(w http.ResponseWriter, r *http.Request) {
	database := db.Shared()
	if !auth.IsAdmin(r, database) {
		http.Error(w, "Forbidden: admin only", http.StatusForbidden)
		return
	}
	id, ok := parseID(w, r, "id")
	if !ok {
		return
	}
	rules, err := db.ListGroupRules(database, id)
	if err != nil {
		logs.WriteLogFile("GroupRulesListHandler: DB query error: " + err.Error())
		http.Error(w, "DB query error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, rules)
}

// GroupRuleCreateHandler creates a membership rule for a group.
// POST /api/v1/groups/{id}/rules (admin only)
func GroupRuleCreateHandler(w http.ResponseWriter, r *http.Request) {
	database := db.Shared()
	if !auth.IsAdmin(r, database) {
		http.Error(w, "Forbidden: admin only", http.StatusForbidden)
		return
	}
	id, ok := parseID(w, r, "id")
	if !ok {
		return
	}
	rule, ok := decodeRule(w, r)
	if !ok {
		return
	}
	ruleID, err := db.CreateGroupRule(database, id, rule.MatchOn, rule.NamePattern, rule.TagKey, rule.TagValue, rule.Priority, rule.Enabled)
	if err != nil {
		logs.WriteLogFile("GroupRuleCreateHandler: DB insert error: " + err.Error())
		http.Error(w, "DB insert error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	_ = db.InsertAudit(database, global.AppConfig.Database.Driver, currentUserEmail(r, database),
		"group.rule.create", "group", fmt.Sprintf("Created rule id=%d for group id=%d", ruleID, id),
		auth.ClientIP(r, global.AppConfig.WebUI.TrustedProxies))
	resp := map[string]interface{}{"id": ruleID}
	warnEmptyRule(database, r, rule.MatchOn, rule.NamePattern, rule.TagKey, rule.TagValue, rule.Enabled, resp)
	writeJSON(w, resp)
}

// warnEmptyRule alerts the operator when an enabled membership rule matches no
// current node: the ring is then empty, which (with empty_dependency=block)
// blocks every dependent ring. It logs a warning and, when the caller passes a
// response object, adds a "warning" field so the tracking screen can surface it.
// It never fails the request.
func warnEmptyRule(database *sql.DB, r *http.Request, matchOn, namePattern, tagKey, tagValue string, enabled bool, resp map[string]interface{}) {
	if !enabled {
		return
	}
	n, err := db.CountAgentsMatchingGroupRule(database, matchOn, namePattern, tagKey, tagValue)
	if err != nil {
		logs.WriteLogFile("GroupRule: failed to count matching nodes: " + err.Error())
		return
	}
	if n == 0 {
		msg := fmt.Sprintf("membership rule (match_on=%s, name_pattern=%q) matches no node; the ring will be empty and block downstream rings", matchOn, namePattern)
		logs.WriteLogFile("WARN [GROUPS] " + msg)
		if resp != nil {
			resp["warning"] = "rule matches no node; the ring will be empty and block every dependent ring (empty_dependency=block)"
		}
	}
}

// GroupRuleUpdateHandler updates a membership rule.
// PUT /api/v1/groups/rules/{ruleId} (admin only)
func GroupRuleUpdateHandler(w http.ResponseWriter, r *http.Request) {
	database := db.Shared()
	if !auth.IsAdmin(r, database) {
		http.Error(w, "Forbidden: admin only", http.StatusForbidden)
		return
	}
	ruleID, ok := parseID(w, r, "ruleId")
	if !ok {
		return
	}
	rule, ok := decodeRule(w, r)
	if !ok {
		return
	}
	if err := db.UpdateGroupRule(database, ruleID, rule.GroupID, rule.MatchOn, rule.NamePattern, rule.TagKey, rule.TagValue, rule.Priority, rule.Enabled); err != nil {
		logs.WriteLogFile("GroupRuleUpdateHandler: DB update error: " + err.Error())
		http.Error(w, "DB update error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	_ = db.InsertAudit(database, global.AppConfig.Database.Driver, currentUserEmail(r, database),
		"group.rule.update", "group", fmt.Sprintf("Updated rule id=%d", ruleID),
		auth.ClientIP(r, global.AppConfig.WebUI.TrustedProxies))
	warnEmptyRule(database, r, rule.MatchOn, rule.NamePattern, rule.TagKey, rule.TagValue, rule.Enabled, nil)
	w.WriteHeader(http.StatusNoContent)
}

// GroupRuleDeleteHandler deletes a membership rule.
// DELETE /api/v1/groups/rules/{ruleId} (admin only)
func GroupRuleDeleteHandler(w http.ResponseWriter, r *http.Request) {
	database := db.Shared()
	if !auth.IsAdmin(r, database) {
		http.Error(w, "Forbidden: admin only", http.StatusForbidden)
		return
	}
	ruleID, ok := parseID(w, r, "ruleId")
	if !ok {
		return
	}
	if err := db.DeleteGroupRule(database, ruleID); err != nil {
		logs.WriteLogFile("GroupRuleDeleteHandler: DB delete error: " + err.Error())
		http.Error(w, "DB delete error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	_ = db.InsertAudit(database, global.AppConfig.Database.Driver, currentUserEmail(r, database),
		"group.rule.delete", "group", fmt.Sprintf("Deleted rule id=%d", ruleID),
		auth.ClientIP(r, global.AppConfig.WebUI.TrustedProxies))
	w.WriteHeader(http.StatusNoContent)
}

// ---------------------------------------------------------------------------
// Per-agent group (resolve / force)
// ---------------------------------------------------------------------------

// AgentGroupGetHandler returns the effective group of an agent (resolved), plus
// its forced assignment when present.
// GET /api/v1/agents/{id}/group (admin only)
func AgentGroupGetHandler(w http.ResponseWriter, r *http.Request) {
	database := db.Shared()
	if !auth.IsAdmin(r, database) {
		http.Error(w, "Forbidden: admin only", http.StatusForbidden)
		return
	}
	agentID := r.PathValue("id")
	resolved, err := db.ResolveAgentGroup(database, agentID)
	if err != nil {
		logs.WriteLogFile("AgentGroupGetHandler: DB query error: " + err.Error())
		http.Error(w, "DB query error", http.StatusInternalServerError)
		return
	}
	assignment, err := db.GetAgentGroupAssignment(database, agentID)
	if err != nil {
		logs.WriteLogFile("AgentGroupGetHandler: DB query error: " + err.Error())
		http.Error(w, "DB query error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]interface{}{"resolved": resolved, "assignment": assignment})
}

// AgentGroupSetHandler forces an agent into a group (or clears the force when
// group_id is 0/null), so it bypasses the auto-calculation.
// PUT /api/v1/agents/{id}/group (admin only)
func AgentGroupSetHandler(w http.ResponseWriter, r *http.Request) {
	database := db.Shared()
	if !auth.IsAdmin(r, database) {
		http.Error(w, "Forbidden: admin only", http.StatusForbidden)
		return
	}
	agentID := r.PathValue("id")
	var req struct {
		GroupID *int64 `json:"group_id"`
		Reason  string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		logs.WriteLogFile("AgentGroupSetHandler: Invalid payload: " + err.Error())
		http.Error(w, "Invalid payload", http.StatusBadRequest)
		return
	}

	actor := currentUserEmail(r, database)
	ip := auth.ClientIP(r, global.AppConfig.WebUI.TrustedProxies)
	before, _ := db.ResolveAgentGroup(database, agentID)

	if req.GroupID == nil || *req.GroupID == 0 {
		if err := db.ClearAgentGroup(database, agentID); err != nil {
			logs.WriteLogFile("AgentGroupSetHandler: DB update error: " + err.Error())
			http.Error(w, "DB update error: "+err.Error(), http.StatusInternalServerError)
			return
		}
		_ = db.InsertAudit(database, global.AppConfig.Database.Driver, actor,
			"group.force.clear", "agent", fmt.Sprintf("Cleared forced group on agent %s", agentID), ip)
	} else {
		// R3 — forcing a node into a ring (out of quarantine / out of the auto
		// calculation) requires a justification, so the escape hatch is auditable.
		if strings.TrimSpace(req.Reason) == "" {
			http.Error(w, "a reason (justification) is required to force a node into a ring", http.StatusBadRequest)
			return
		}
		if _, err := db.GetGroup(database, *req.GroupID); err != nil {
			logs.WriteLogFile("AgentGroupSetHandler: DB query error: " + err.Error())
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}
		if err := db.SetAgentGroup(database, agentID, *req.GroupID, req.Reason, actor); err != nil {
			logs.WriteLogFile("AgentGroupSetHandler: DB update error: " + err.Error())
			http.Error(w, "DB update error: "+err.Error(), http.StatusInternalServerError)
			return
		}
		_ = db.InsertAudit(database, global.AppConfig.Database.Driver, actor,
			"group.force.set", "agent", fmt.Sprintf("Forced agent %s into group id=%d (%s)", agentID, *req.GroupID, req.Reason), ip)
	}
	// Capture a group move (in/out of a group) following the force change.
	detectAgentGroupMove(database, agentID, actor, ip, "force", before)
	w.WriteHeader(http.StatusNoContent)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func parseID(w http.ResponseWriter, r *http.Request, key string) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue(key), 10, 64)
	if err != nil {
		http.Error(w, "Invalid id", http.StatusBadRequest)
		return 0, false
	}
	return id, true
}

func decodeRule(w http.ResponseWriter, r *http.Request) (*schema.GroupRule, bool) {
	var req struct {
		GroupID     int64  `json:"group_id"`
		MatchOn     string `json:"match_on"`
		NamePattern string `json:"name_pattern"`
		TagKey      string `json:"tag_key"`
		TagValue    string `json:"tag_value"`
		Priority    int    `json:"priority"`
		Enabled     *bool  `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		logs.WriteLogFile("decodeRule: Invalid payload: " + err.Error())
		http.Error(w, "Invalid payload", http.StatusBadRequest)
		return nil, false
	}
	// R3 — a rule based on the node name only is no longer allowed (the node
	// declares its own name at registration). Only "tag" and "both" (tag AND
	// name regex) are valid, and each requires a non-empty tag_key.
	switch req.MatchOn {
	case "tag", "both":
	default:
		http.Error(w, "Invalid match_on: must be 'tag' or 'both' (a rule based on the node name only is not allowed)", http.StatusBadRequest)
		return nil, false
	}
	if strings.TrimSpace(req.TagKey) == "" {
		http.Error(w, "match_on="+req.MatchOn+" requires a non-empty tag_key", http.StatusBadRequest)
		return nil, false
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	return &schema.GroupRule{
		GroupID:     req.GroupID,
		MatchOn:     req.MatchOn,
		NamePattern: req.NamePattern,
		TagKey:      req.TagKey,
		TagValue:    req.TagValue,
		Priority:    req.Priority,
		Enabled:     enabled,
	}, true
}
