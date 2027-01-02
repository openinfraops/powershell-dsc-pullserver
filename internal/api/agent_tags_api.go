package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/dsc"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// AgentTagsListHandler lists all key/value tags of an agent. The store is
// injected at route registration (OPT6/F24): the handler holds no sql.DB handle
// and runs no SQL of its own.
//
//	GET /api/v1/agents/{id}/tags
func AgentTagsListHandler(s *store.TagStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		agentId := r.PathValue("id")
		tags, err := s.GetAgentTags(agentId)
		if err != nil {
			logs.Errorf("AgentTagsListHandler: DB query error: %s", err.Error())
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(tags)
	}
}

// AgentTagsSetHandler adds a value to a key tag for an agent. The store is
// injected at route registration (OPT6/F24).
//
//	PUT /api/v1/agents/{id}/tags
func AgentTagsSetHandler(s *store.TagStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		agentId := r.PathValue("id")
		database := s.DB()
		if !auth.IsAdmin(r, database) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}
		var req struct {
			Key            string `json:"key"`
			Value          string `json:"value"`
			ConfirmOverlap bool   `json:"confirm_overlap"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Key == "" || req.Value == "" {
			if err != nil {
				logs.Errorf("AgentTagsSetHandler: Invalid key/value: %s", err.Error())
			} else {
				logs.Errorf("AgentTagsSetHandler: Invalid key/value: missing key or value")
			}
			http.Error(w, "Invalid key/value", http.StatusBadRequest)
			return
		}
		// SEC2/F31 — refuse a tag that would make the node match rules of two rings,
		// unless the operator explicitly confirms the overlap (409 otherwise).
		if !assertTagOverlapForAgent(w, database, agentId, req.Key, req.Value, req.ConfirmOverlap) {
			return
		}
		// Capture the previous values of this tag key so the audit records the
		// before/after state, with emphasis on the "environment" tag.
		prev := tagValuesForAudit(database, agentId, req.Key)
		// Resolve the node's current group before the change, so a group move
		// triggered by the tag change can be detected afterwards.
		before, _ := s.ResolveAgentGroup(agentId)
		beforeQuarantined, qErr := s.AgentQuarantineState(agentId)
		if qErr != nil {
			logs.Errorf("AgentTagsSetHandler: DB error resolving quarantine state: %s", qErr.Error())
			http.Error(w, "Internal error", http.StatusInternalServerError)
			return
		}
		if err := s.SetAgentTag(agentId, req.Key, req.Value); err != nil {
			logs.Errorf("AgentTagsSetHandler: DB update error: %s", err.Error())
			http.Error(w, "Internal error", http.StatusInternalServerError)
			return
		}
		// F1 — every tag writer applies the same effects: refresh membership, mark
		// the config stale, and recompile a node that just left quarantine.
		applyTagChangeEffects(s, agentId, beforeQuarantined)
		_ = store.InsertAuditBeforeAfter(database, config.Current.Database.Driver, currentUserEmail(r, database),
			"tag.set", "agent",
			fmt.Sprintf("Set tag %s=%s on agent %s (previous: %s)", req.Key, req.Value, agentId, prev),
			prev, req.Value, auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
		if req.ConfirmOverlap {
			auditTagOverlapConfirm(r, database, agentId, req.Key, req.Value)
		}
		detectAgentGroupMove(database, agentId, currentUserEmail(r, database), auth.ClientIP(r, config.Current.WebUI.TrustedProxies), "tag.set", before)
		w.WriteHeader(http.StatusNoContent)
	}
}

// AgentTagsDeleteHandler removes a specific tag value (key/value) or all tags. The
// store is injected at route registration (OPT6/F24).
//
//	DELETE /api/v1/agents/{id}/tags
func AgentTagsDeleteHandler(s *store.TagStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		agentId := r.PathValue("id")
		database := s.DB()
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
				logs.Errorf("AgentTagsDeleteHandler: Invalid payload: %s", err.Error())
				http.Error(w, "Invalid key/value", http.StatusBadRequest)
				return
			}
		}

		if key != "" || value != "" {
			if key == "" || value == "" {
				logs.Errorf("AgentTagsDeleteHandler: Invalid key/value: missing key or value")
				http.Error(w, "Invalid key/value", http.StatusBadRequest)
				return
			}
			prev := tagValuesForAudit(database, agentId, key)
			before, _ := s.ResolveAgentGroup(agentId)
			beforeQuarantined, qErr := s.AgentQuarantineState(agentId)
			if qErr != nil {
				logs.Errorf("AgentTagsDeleteHandler: DB error resolving quarantine state: %s", qErr.Error())
				http.Error(w, "Internal error", http.StatusInternalServerError)
				return
			}
			if err := s.DeleteAgentTag(agentId, key, value); err != nil {
				logs.Errorf("AgentTagsDeleteHandler: DB delete error: %s", err.Error())
				http.Error(w, "Internal error", http.StatusInternalServerError)
				return
			}
			// F1 — same effects as every other tag writer (see applyTagChangeEffects).
			applyTagChangeEffects(s, agentId, beforeQuarantined)
			_ = store.InsertAuditBeforeAfter(database, config.Current.Database.Driver, currentUserEmail(r, database),
				"tag.delete", "agent",
				fmt.Sprintf("Delete tag %s=%s on agent %s (previous: %s)", key, value, agentId, prev),
				prev, "(removed)", auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
			detectAgentGroupMove(database, agentId, currentUserEmail(r, database), auth.ClientIP(r, config.Current.WebUI.TrustedProxies), "tag.delete", before)
		} else {
			prev := allTagsForAudit(database, agentId)
			before, _ := s.ResolveAgentGroup(agentId)
			beforeQuarantined, qErr := s.AgentQuarantineState(agentId)
			if qErr != nil {
				logs.Errorf("AgentTagsDeleteHandler: DB error resolving quarantine state: %s", qErr.Error())
				http.Error(w, "Internal error", http.StatusInternalServerError)
				return
			}
			if err := s.DeleteAllAgentTags(agentId); err != nil {
				logs.Errorf("AgentTagsDeleteHandler: DB delete-all error: %s", err.Error())
				http.Error(w, "Internal error", http.StatusInternalServerError)
				return
			}
			// F1 — same effects as every other tag writer (see applyTagChangeEffects).
			applyTagChangeEffects(s, agentId, beforeQuarantined)
			_ = store.InsertAuditBeforeAfter(database, config.Current.Database.Driver, currentUserEmail(r, database),
				"tag.delete", "agent",
				fmt.Sprintf("Delete all tags on agent %s (previous: %s)", agentId, prev),
				prev, "(removed)", auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
			detectAgentGroupMove(database, agentId, currentUserEmail(r, database), auth.ClientIP(r, config.Current.WebUI.TrustedProxies), "tag.delete", before)
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// refreshAgentAfterTagWrite refreshes the node's membership/quarantine cache and
// marks its configuration stale. It is the shared core of applyTagChangeEffects,
// split out so the bulk path can refresh and then batch the recompile step
// instead of firing one compile per released node (F1).
func refreshAgentAfterTagWrite(s *store.TagStore, agentID string) {
	_ = s.RefreshAgentMembershipCache(agentID)
	_ = s.MarkAgentNeedsRecompile(agentID)
}

// applyTagChangeEffects is the single place that runs after any tag write on a
// registered node: refresh membership/quarantine, mark the config stale, and
// compile a node that has just left quarantine (F1). Every tag writer must call
// it so no path can forget the effects (the bulk path previously skipped the
// refresh and the release, leaving a node stuck in quarantine / never compiled).
func applyTagChangeEffects(s *store.TagStore, agentID string, wasQuarantined bool) {
	refreshAgentAfterTagWrite(s, agentID)
	releaseNodeAfterTagChange(s, agentID, wasQuarantined)
}

// releaseNodeAfterTagChange triggers an async recompile when a tag change released
// a node from quarantine (R16). A node that was quarantined (no tag) and now
// carries at least one tag must be recompiled before it can be served;
// needs_recompile is already set to 1 by the caller, but there is no background
// consumer of that flag, so the recompile has to be fired explicitly — exactly as
// the force path (groups_api.go) and the group-rule paths already do. If the node
// is still quarantined afterwards (e.g. delete-all removed its last tag) nothing
// is compiled: it is not served.
func releaseNodeAfterTagChange(s *store.TagStore, agentId string, wasQuarantined bool) {
	if !wasQuarantined {
		return
	}
	// Fail closed (F9): if we cannot resolve the node's quarantine state after the
	// write, we cannot prove it left quarantine, so we do not release/recompile it.
	// A quarantined node is never served, so keeping it quarantined is the safe
	// outcome; the stale-flag set by refreshAgentAfterTagWrite still lands in a
	// later membership reconcile.
	nowQuarantined, err := s.AgentQuarantineState(agentId)
	if err != nil {
		logs.Errorf("AgentTagsHandler: DB error re-checking quarantine for %s: %s", agentId, err.Error())
		return
	}
	if nowQuarantined {
		return
	}
	nodeName, _, _ := s.NodeName(agentId)
	dsc.TriggerNodeRecompileAsync(s.DB(), agentId, nodeName)
}
