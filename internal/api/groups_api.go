package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/dsc"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/platform/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"
)

// ---------------------------------------------------------------------------
// Groups
// ---------------------------------------------------------------------------

// GroupListHandler lists all deployment groups, with rule and member counts. The
// store is injected at route registration (OPT6/F24). It is readable by any
// authenticated user so the Deployment rings screen is consultable read-only by
// a `user` role; writes are admin only (defense in depth in each handler).
//
//	GET /api/v1/groups (any authenticated user)
func GroupListHandler(s *store.GroupStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		groups, err := s.ListGroups()
		if err != nil {
			logs.Errorf("GroupListHandler: DB query error: %s", err.Error())
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}
		writeJSON(w, groups)
	}
}

// GroupOverlapsHandler lists the nodes whose tags match the membership rules of
// more than one ring, with the ring they resolve to and the others they also
// match (SEC2/F31). High flags a node whose resolved ring is upstream of another
// matched ring in the release order, i.e. the node would be served from a ring
// that releases before another ring it also matches.
//
//	GET /api/v1/groups/overlaps (admin only)
func GroupOverlapsHandler(s *store.GroupStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !auth.IsAdmin(r, s.DB()) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}
		overlaps, err := s.ListOverlapNodes()
		if err != nil {
			logs.Errorf("GroupOverlapsHandler: DB query error: %s", err.Error())
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}
		writeJSON(w, overlaps)
	}
}

// GroupGetHandler returns a single group.
//
//	GET /api/v1/groups/{id} (admin only)
func GroupGetHandler(s *store.GroupStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !auth.IsAdmin(r, s.DB()) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}
		id, ok := parseID(w, r, "id")
		if !ok {
			return
		}
		g, err := s.GetGroup(id)
		if err != nil {
			logs.Errorf("GroupGetHandler: DB query error: %s", err.Error())
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}
		if g == nil {
			http.Error(w, "Group not found", http.StatusNotFound)
			return
		}
		if rc, err := s.CountGroupRules(id); err == nil {
			g.RuleCount = rc
		}
		if mc, err := s.CountGroupMembers(id); err == nil {
			g.MemberCount = mc
		}
		writeJSON(w, g)
	}
}

// GroupSyncHandler recomputes the group members (forced + auto), marks each
// member node for recompilation AND triggers the actual compilation in the
// background, so the nodes pick up the group's configuration.
//
//	POST /api/v1/groups/{id}/sync (admin only)
func GroupSyncHandler(s *store.GroupStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !auth.IsAdmin(r, s.DB()) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}
		id, ok := parseID(w, r, "id")
		if !ok {
			return
		}
		members, err := s.ListGroupMembers(id)
		if err != nil {
			logs.Errorf("GroupSyncHandler: DB query error: %s", err.Error())
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}
		targets := make([]dsc.RecompileTarget, 0, len(members))
		for _, m := range members {
			leftOut, err := dsc.PreEnrolmentLeftOut(s.DB(), m.AgentID, m.NodeName)
			if err != nil {
				logs.Errorf("GroupSyncHandler: %v", err)
				http.Error(w, "DB query error", http.StatusInternalServerError)
				return
			}
			if leftOut {
				logs.Warnf("GroupSyncHandler: %s was not compiled: %s", m.NodeName, dsc.ActiveNodeHasNameMessage)
				continue
			}
			_ = s.MarkAgentNeedsRecompile(m.AgentID)
			targets = append(targets, dsc.RecompileTarget{AgentID: m.AgentID, NodeName: m.NodeName})
		}
		// One after the other, in the background. Without a repository the nodes stay
		// marked.
		if err := dsc.RecompileNodes(s.DB(), targets); err != nil {
			logs.Warnf("GroupSyncHandler: the nodes of group %d were not compiled: %v", id, err)
		}
		_ = store.InsertAudit(s.DB(), config.Current.Database.Driver, currentUserEmail(r, s.DB()),
			"group.sync", "group", fmt.Sprintf("Requested configuration refresh for %d member nodes of group id=%d", len(members), id),
			auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
		writeJSON(w, map[string]interface{}{"synced": len(members)})
	}
}

// GroupCreateHandler creates a deployment group.
//
//	POST /api/v1/groups (admin only)
func GroupCreateHandler(s *store.GroupStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !auth.IsAdmin(r, s.DB()) {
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
				logs.Errorf("GroupCreateHandler: Invalid payload: %s", err.Error())
			} else {
				logs.Errorf("GroupCreateHandler: Invalid payload: missing name")
			}
			http.Error(w, "Invalid payload: name is required", http.StatusBadRequest)
			return
		}
		id, err := s.CreateGroup(req.Name, req.Description, req.Position)
		if err != nil {
			logs.Errorf("GroupCreateHandler: DB insert error: %s", err.Error())
			http.Error(w, "Internal error", http.StatusInternalServerError)
			return
		}
		_ = store.InsertAudit(s.DB(), config.Current.Database.Driver, currentUserEmail(r, s.DB()),
			"group.create", "group", fmt.Sprintf("Created group %s (id=%d)", req.Name, id),
			auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
		writeJSON(w, map[string]interface{}{"id": id})
	}
}

// GroupUpdateHandler updates a deployment group.
//
//	PUT /api/v1/groups/{id} (admin only)
func GroupUpdateHandler(s *store.GroupStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !auth.IsAdmin(r, s.DB()) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}
		id, ok := parseID(w, r, "id")
		if !ok {
			return
		}
		var req struct {
			Name          string `json:"name"`
			Description   string `json:"description"`
			Position      int    `json:"position"`
			ConfirmChange bool   `json:"confirm_change"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Name == "" {
			if err != nil {
				logs.Errorf("GroupUpdateHandler: Invalid payload: %s", err.Error())
			} else {
				logs.Errorf("GroupUpdateHandler: Invalid payload: missing name")
			}
			http.Error(w, "Invalid payload: name is required", http.StatusBadRequest)
			return
		}
		// SEC2/F31 — changing a ring's position re-orders the matching priority and
		// can move nodes to another ring. Report how many would move and require
		// confirmation above zero (409 otherwise); the move is audited.
		old, err := s.GetGroup(id)
		if err != nil {
			logs.Errorf("GroupUpdateHandler: DB query error: %s", err.Error())
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}
		if old == nil {
			http.Error(w, "Group not found", http.StatusNotFound)
			return
		}
		applied := applyGroupChangeWithMovePreview(w, r, s.DB(), "group.rule_change",
			fmt.Sprintf("group %s position change (id=%d)", req.Name, id), req.ConfirmChange,
			func() error {
				return s.UpdateGroup(id, req.Name, req.Description, req.Position)
			},
			func() error {
				return s.UpdateGroup(id, old.Name, old.Description, old.Position)
			})
		if !applied {
			return
		}
		_ = store.InsertAudit(s.DB(), config.Current.Database.Driver, currentUserEmail(r, s.DB()),
			"group.update", "group", fmt.Sprintf("Updated group %s (id=%d)", req.Name, id),
			auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
		w.WriteHeader(http.StatusNoContent)
	}
}

// GroupDeleteHandler deletes a group and its rules/assignments.
//
//	DELETE /api/v1/groups/{id} (admin only)
func GroupDeleteHandler(s *store.GroupStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !auth.IsAdmin(r, s.DB()) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}
		id, ok := parseID(w, r, "id")
		if !ok {
			return
		}
		g, err := s.GetGroup(id)
		if err != nil {
			logs.Errorf("GroupDeleteHandler: DB query error: %s", err.Error())
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}
		if g == nil {
			http.Error(w, "Group not found", http.StatusNotFound)
			return
		}
		if err := s.DeleteGroup(id); err != nil {
			if errors.Is(err, store.ErrGroupHasDependents) {
				http.Error(w, "Another ring depends on this one: remove that dependency first", http.StatusConflict)
				return
			}
			logs.Errorf("GroupDeleteHandler: DB delete error: %s", err.Error())
			http.Error(w, "Internal error", http.StatusInternalServerError)
			return
		}
		_ = store.InsertAudit(s.DB(), config.Current.Database.Driver, currentUserEmail(r, s.DB()),
			"group.delete", "group", fmt.Sprintf("Deleted group %s (id=%d)", g.Name, id),
			auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
		w.WriteHeader(http.StatusNoContent)
	}
}

// GroupMembersListHandler lists the nodes that are members of a group (forced +
// auto, deduplicated).
//
//	GET /api/v1/groups/{id}/members (admin only)
func GroupMembersListHandler(s *store.GroupStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !auth.IsAdmin(r, s.DB()) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}
		id, ok := parseID(w, r, "id")
		if !ok {
			return
		}
		members, err := s.ListGroupMembers(id)
		if err != nil {
			logs.Errorf("GroupMembersListHandler: DB query error: %s", err.Error())
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}
		writeJSON(w, members)
	}
}

// OrphanedGroupGetHandler returns the built-in, virtual "Orphaned" group
// (id=0). It holds every node whose effective group is nil and is not
// deletable/editable.
//
//	GET /api/v1/groups/orphaned (admin only)
func OrphanedGroupGetHandler(s *store.GroupStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !auth.IsAdmin(r, s.DB()) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}
		g, err := s.OrphanedGroup()
		if err != nil {
			logs.Errorf("OrphanedGroupGetHandler: DB query error: %s", err.Error())
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}
		writeJSON(w, g)
	}
}

// OrphanedMembersListHandler lists the nodes whose effective group is nil
// (members of the built-in "Orphaned" group).
//
//	GET /api/v1/groups/orphaned/members (admin only)
func OrphanedMembersListHandler(s *store.GroupStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !auth.IsAdmin(r, s.DB()) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}
		members, err := s.ListOrphanedAgents()
		if err != nil {
			logs.Errorf("OrphanedMembersListHandler: DB query error: %s", err.Error())
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}
		writeJSON(w, members)
	}
}

// ---------------------------------------------------------------------------
// Group rules
// ---------------------------------------------------------------------------

// GroupRulesListHandler lists the membership rules of a group.
//
//	GET /api/v1/groups/{id}/rules (admin only)
func GroupRulesListHandler(s *store.GroupStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !auth.IsAdmin(r, s.DB()) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}
		id, ok := parseID(w, r, "id")
		if !ok {
			return
		}
		rules, err := s.ListGroupRules(id)
		if err != nil {
			logs.Errorf("GroupRulesListHandler: DB query error: %s", err.Error())
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}
		writeJSON(w, rules)
	}
}

// GroupRuleCreateHandler creates a membership rule for a group.
//
//	POST /api/v1/groups/{id}/rules (admin only)
func GroupRuleCreateHandler(s *store.GroupStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		database := s.DB()
		if !auth.IsAdmin(r, database) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}
		id, ok := parseID(w, r, "id")
		if !ok {
			return
		}
		rule, _, ok := decodeRule(w, r)
		if !ok {
			return
		}
		ruleID, err := s.CreateGroupRule(id, rule.MatchOn, rule.NamePattern, rule.TagKey, rule.TagValue, rule.Priority, rule.Enabled)
		if err != nil {
			logs.Errorf("GroupRuleCreateHandler: DB insert error: %s", err.Error())
			http.Error(w, "Internal error", http.StatusInternalServerError)
			return
		}
		_ = store.InsertAudit(database, config.Current.Database.Driver, currentUserEmail(r, database),
			"group.rule.create", "group", fmt.Sprintf("Created rule id=%d for group id=%d", ruleID, id),
			auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
		resp := map[string]interface{}{"id": ruleID}
		warnEmptyRule(s, r, rule.MatchOn, rule.NamePattern, rule.TagKey, rule.TagValue, rule.Enabled, resp)
		writeJSON(w, resp)
	}
}

// warnEmptyRule alerts the operator when an enabled membership rule matches no
// current node: the ring is then empty, which (with empty_dependency=block)
// blocks every dependent ring. It logs a warning and, when the caller passes a
// response object, adds a "warning" field so the tracking screen can surface it.
// It never fails the request.
func warnEmptyRule(s *store.GroupStore, r *http.Request, matchOn, namePattern, tagKey, tagValue string, enabled bool, resp map[string]interface{}) {
	if !enabled {
		return
	}
	n, err := s.CountAgentsMatchingGroupRule(matchOn, namePattern, tagKey, tagValue)
	if err != nil {
		logs.Errorf("GroupRule: failed to count matching nodes: %s", err.Error())
		return
	}
	if n == 0 {
		msg := fmt.Sprintf("membership rule (match_on=%s, name_pattern=%q) matches no node; the ring will be empty and block downstream rings", matchOn, namePattern)
		logs.Warnf("[GROUPS] %s", msg)
		if resp != nil {
			resp["warning"] = "rule matches no node; the ring will be empty and block every dependent ring (empty_dependency=block)"
		}
	}
}

// GroupRuleUpdateHandler updates a membership rule.
//
//	PUT /api/v1/groups/rules/{ruleId} (admin only)
func GroupRuleUpdateHandler(s *store.GroupStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		database := s.DB()
		if !auth.IsAdmin(r, database) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}
		ruleID, ok := parseID(w, r, "ruleId")
		if !ok {
			return
		}
		rule, confirmChange, ok := decodeRule(w, r)
		if !ok {
			return
		}
		// SEC2/F31 — saving a rule can move nodes to another ring. Report how many
		// would move and require confirmation above zero (409 otherwise).
		old, err := s.GetGroupRule(ruleID)
		if err != nil {
			logs.Errorf("GroupRuleUpdateHandler: DB query error: %s", err.Error())
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}
		applied := applyGroupChangeWithMovePreview(w, r, database, "group.rule_change",
			fmt.Sprintf("rule id=%d update", ruleID), confirmChange,
			func() error {
				return s.UpdateGroupRule(ruleID, rule.GroupID, rule.MatchOn, rule.NamePattern, rule.TagKey, rule.TagValue, rule.Priority, rule.Enabled)
			},
			func() error {
				if old == nil {
					return nil
				}
				return s.UpdateGroupRule(ruleID, old.GroupID, old.MatchOn, old.NamePattern, old.TagKey, old.TagValue, old.Priority, old.Enabled)
			})
		if !applied {
			return
		}
		_ = store.InsertAudit(database, config.Current.Database.Driver, currentUserEmail(r, database),
			"group.rule.update", "group", fmt.Sprintf("Updated rule id=%d", ruleID),
			auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
		warnEmptyRule(s, r, rule.MatchOn, rule.NamePattern, rule.TagKey, rule.TagValue, rule.Enabled, nil)
		w.WriteHeader(http.StatusNoContent)
	}
}

// GroupRuleDeleteHandler deletes a membership rule.
//
//	DELETE /api/v1/groups/rules/{ruleId} (admin only)
func GroupRuleDeleteHandler(s *store.GroupStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		database := s.DB()
		if !auth.IsAdmin(r, database) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}
		ruleID, ok := parseID(w, r, "ruleId")
		if !ok {
			return
		}
		if err := s.DeleteGroupRule(ruleID); err != nil {
			logs.Errorf("GroupRuleDeleteHandler: DB delete error: %s", err.Error())
			http.Error(w, "Internal error", http.StatusInternalServerError)
			return
		}
		_ = store.InsertAudit(database, config.Current.Database.Driver, currentUserEmail(r, database),
			"group.rule.delete", "group", fmt.Sprintf("Deleted rule id=%d", ruleID),
			auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
		w.WriteHeader(http.StatusNoContent)
	}
}

// ---------------------------------------------------------------------------
// Per-agent group (resolve / force)
// ---------------------------------------------------------------------------

// AgentGroupGetHandler returns the effective group of an agent (resolved), plus
// its forced assignment when present.
//
//	GET /api/v1/agents/{id}/group (admin only)
func AgentGroupGetHandler(s *store.GroupStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		database := s.DB()
		if !auth.IsAdmin(r, database) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}
		agentID := r.PathValue("id")
		resolved, err := s.ResolveAgentGroup(agentID)
		if err != nil {
			logs.Errorf("AgentGroupGetHandler: DB query error: %s", err.Error())
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}
		assignment, err := s.GetAgentGroupAssignment(agentID)
		if err != nil {
			logs.Errorf("AgentGroupGetHandler: DB query error: %s", err.Error())
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]interface{}{"resolved": resolved, "assignment": assignment})
	}
}

// AgentGroupSetHandler forces an agent into a group (or clears the force when
// group_id is 0/null), so it bypasses the auto-calculation.
//
//	PUT /api/v1/agents/{id}/group (admin only)
func AgentGroupSetHandler(s *store.GroupStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		database := s.DB()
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
			logs.Errorf("AgentGroupSetHandler: Invalid payload: %s", err.Error())
			http.Error(w, "Invalid payload", http.StatusBadRequest)
			return
		}

		actor := currentUserEmail(r, database)
		ip := auth.ClientIP(r, config.Current.WebUI.TrustedProxies)
		before, _ := s.ResolveAgentGroup(agentID)

		if req.GroupID == nil || *req.GroupID == 0 {
			if err := s.ClearAgentGroup(agentID); err != nil {
				logs.Errorf("AgentGroupSetHandler: DB update error: %s", err.Error())
				http.Error(w, "Internal error", http.StatusInternalServerError)
				return
			}
			_ = store.InsertAudit(database, config.Current.Database.Driver, actor,
				"group.force.clear", "agent", fmt.Sprintf("Cleared forced group on agent %s", agentID), ip)
		} else {
			// R3 — forcing a node into a ring (out of quarantine / out of the auto
			// calculation) requires a justification, so the escape hatch is auditable.
			if strings.TrimSpace(req.Reason) == "" {
				http.Error(w, "a reason (justification) is required to force a node into a ring", http.StatusBadRequest)
				return
			}
			if _, err := s.GetGroup(*req.GroupID); err != nil {
				logs.Errorf("AgentGroupSetHandler: DB query error: %s", err.Error())
				http.Error(w, "DB query error", http.StatusInternalServerError)
				return
			}
			if err := s.SetAgentGroup(agentID, *req.GroupID, req.Reason, actor); err != nil {
				logs.Errorf("AgentGroupSetHandler: DB update error: %s", err.Error())
				http.Error(w, "Internal error", http.StatusInternalServerError)
				return
			}
			_ = store.InsertAudit(database, config.Current.Database.Driver, actor,
				"group.force.set", "agent", fmt.Sprintf("Forced agent %s into group id=%d (%s)", agentID, *req.GroupID, req.Reason), ip)
		}
		// Capture a group move (in/out of a group) following the force change.
		detectAgentGroupMove(database, agentID, actor, ip, "force", before)
		w.WriteHeader(http.StatusNoContent)
	}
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

func decodeRule(w http.ResponseWriter, r *http.Request) (*schema.GroupRule, bool, bool) {
	var req struct {
		GroupID       int64  `json:"group_id"`
		MatchOn       string `json:"match_on"`
		NamePattern   string `json:"name_pattern"`
		TagKey        string `json:"tag_key"`
		TagValue      string `json:"tag_value"`
		Priority      int    `json:"priority"`
		Enabled       *bool  `json:"enabled"`
		ConfirmChange bool   `json:"confirm_change"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		logs.Errorf("decodeRule: Invalid payload: %s", err.Error())
		http.Error(w, "Invalid payload", http.StatusBadRequest)
		return nil, false, false
	}
	// R3 — a rule based on the node name only is no longer allowed (the node
	// declares its own name at registration). Only "tag" and "both" (tag AND
	// name regex) are valid, and each requires a non-empty tag_key.
	switch req.MatchOn {
	case "tag", "both":
	default:
		http.Error(w, "Invalid match_on: must be 'tag' or 'both' (a rule based on the node name only is not allowed)", http.StatusBadRequest)
		return nil, false, false
	}
	if strings.TrimSpace(req.TagKey) == "" {
		http.Error(w, "match_on="+req.MatchOn+" requires a non-empty tag_key", http.StatusBadRequest)
		return nil, false, false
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
	}, req.ConfirmChange, true
}
