package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/logs"
)

// ---------------------------------------------------------------------------
// Progressive rollout (deployment rings / gate) API
// ---------------------------------------------------------------------------

// RolloutOverviewHandler returns the read-only rollout tracking state: the
// master switch plus, for every deployment ring, its policy, gate state,
// progress and dependency edges. Readable by any authenticated user (the
// tracking screen is visible to the `user` role); actions are admin only.
// GET /api/v1/rollout
func RolloutOverviewHandler(w http.ResponseWriter, r *http.Request) {
	database := db.Shared()
	groups, err := db.ListGroups(database)
	if err != nil {
		logs.WriteLogFile("RolloutOverviewHandler: DB query error: " + err.Error())
		http.Error(w, "DB query error", http.StatusInternalServerError)
		return
	}
	enabled := db.RolloutEnabled(database)
	paused := db.GroupDeploymentPaused(database)
	out := []map[string]interface{}{}
	for _, g := range groups {
		// Quarantine (id=-1) holds untagged nodes (R3): it is a membership /
		// serving policy, not a deployment ring. It is therefore excluded from
		// the rollout overview (the "deployment lots" screen).
		if g.Quarantine {
			continue
		}
		gate, _ := db.GetGroupGate(database, g.ID)
		policy, _ := db.GetRolloutPolicy(database, g.ID)
		progress, _ := db.ComputeGroupProgress(database, g.ID)
		deps, _ := db.ListGroupDependencies(database, g.ID)
		dependents, _ := db.ListGroupDependents(database, g.ID)
		out = append(out, map[string]interface{}{
			"id":           g.ID,
			"name":         g.Name,
			"orphaned":     g.Orphaned,
			"member_count": g.MemberCount,
			"policy": map[string]interface{}{
				"gate_enabled":              policy.GateEnabled,
				"promotion_mode":            policy.PromotionMode,
				"promotion_percent":         policy.PromotionPercent,
				"failure_tolerance_percent": policy.FailureTolerancePct,
				"observation_minutes":       policy.ObservationMinutes,
				"empty_dependency":          policy.EmptyDependency,
			},
			"gate": map[string]interface{}{
				"state":             gate.State,
				"version":           gate.Version,
				"percent":           gate.Percent,
				"applied_members":   gate.AppliedMembers,
				"validated_members": gate.ValidatedMembers,
				"total_members":     gate.TotalMembers,
				"blocking_reason":   gate.BlockingReason,
				"missing_nodes":     gate.MissingNodes,
				"forced_version":    gate.ForcedVersion,
				"forced_by":         gate.ForcedBy,
				"forced_reason":     gate.ForcedReason,
				"forced_at":         gate.ForcedAt,
				"frozen_manually":   gate.FrozenManually,
				// Version-scoped deployment window (Partie B.1): the version whose
				// member set is currently pinned. Empty = no open window.
				"deploying_version": gate.DeployingVersion,
			},
			"progress": map[string]interface{}{
				"total":     progress.Total,
				"applied":   progress.Applied,
				"validated": progress.Validated,
				"failed":    progress.Failed,
				"missing":   progress.Missing,
			},
			// Empty flags a ring that currently has NO active member (all nodes
			// in maintenance/trash, or a rule that matches nothing). The tracking
			// screen shows it so an operator does not mistake it for a satisfied
			// ring; a downstream ring is still blocked by it (see empty_dependency).
			"empty":        progress.Total == 0,
			"dependencies": deps,
			"dependents":   dependents,
		})
	}
	writeJSON(w, map[string]interface{}{"enabled": enabled, "paused": paused, "groups": out})
}

// RolloutPauseHandler sets or clears the global deploy-by-group pause (Partie
// B.2). When paused, the rollout is suspended for every ring (a clean stop)
// without opening the gate or clearing the membership. Admin only.
// PUT /api/v1/rollout/pause, body {"paused": true|false}
func RolloutPauseHandler(w http.ResponseWriter, r *http.Request) {
	database := db.Shared()
	if !auth.IsAdmin(r, database) {
		http.Error(w, "Forbidden: admin only", http.StatusForbidden)
		return
	}
	var req struct {
		Paused bool `json:"paused"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid payload", http.StatusBadRequest)
		return
	}
	if err := db.SetGroupDeploymentPaused(database, global.AppConfig.Database.Driver, req.Paused); err != nil {
		http.Error(w, "Failed to set rollout pause: "+err.Error(), http.StatusInternalServerError)
		return
	}
	actor := currentUserEmail(r, database)
	action := "rollout.pause"
	if !req.Paused {
		action = "rollout.resume"
	}
	_ = db.InsertAudit(database, global.AppConfig.Database.Driver, actor, action, "deployment",
		fmt.Sprintf("Global rollout pause set to %v", req.Paused),
		auth.ClientIP(r, global.AppConfig.WebUI.TrustedProxies))
	writeJSON(w, map[string]interface{}{"paused": req.Paused})
}

// RolloutGateEventsHandler returns the append-only gate history for a group.
// GET /api/v1/rollout/gates/{id}/events (read, any authenticated user)
func RolloutGateEventsHandler(w http.ResponseWriter, r *http.Request) {
	database := db.Shared()
	id, ok := parseID(w, r, "id")
	if !ok {
		return
	}
	limit := 0
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			limit = n
		}
	}
	events, err := db.ListGroupGateEvents(database, id, limit)
	if err != nil {
		logs.WriteLogFile("RolloutGateEventsHandler: DB query error: " + err.Error())
		http.Error(w, "DB query error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, events)
}

// RolloutGateForceHandler opens a ring's gate for the current version (version
// scoped), with a mandatory justification. It overrides a dependency or a manual
// promotion gate for that version only.
// POST /api/v1/rollout/gates/{id}/force (admin only)
func RolloutGateForceHandler(w http.ResponseWriter, r *http.Request) {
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
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid payload", http.StatusBadRequest)
		return
	}
	if err := db.ForceGroupGateOpen(database, global.AppConfig.Database.Driver, id, currentUserEmail(r, database), req.Reason); err != nil {
		http.Error(w, "Failed to force gate open: "+err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]interface{}{"status": "forced_open"})
}

// RolloutGateFreezeHandler freezes a ring's gate: its nodes stop receiving new
// configurations until an admin unfreezes it. Mandatory justification.
// POST /api/v1/rollout/gates/{id}/freeze (admin only)
func RolloutGateFreezeHandler(w http.ResponseWriter, r *http.Request) {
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
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid payload", http.StatusBadRequest)
		return
	}
	if err := db.FreezeGroupGate(database, global.AppConfig.Database.Driver, id, currentUserEmail(r, database), req.Reason); err != nil {
		http.Error(w, "Failed to freeze gate: "+err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]interface{}{"status": "frozen"})
}

// RolloutGateUnfreezeHandler clears a manual freeze, returning the ring to
// automatic gate evaluation.
// POST /api/v1/rollout/gates/{id}/unfreeze (admin only)
func RolloutGateUnfreezeHandler(w http.ResponseWriter, r *http.Request) {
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
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid payload", http.StatusBadRequest)
		return
	}
	if err := db.UnfreezeGroupGate(database, global.AppConfig.Database.Driver, id, currentUserEmail(r, database), req.Reason); err != nil {
		http.Error(w, "Failed to unfreeze gate: "+err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]interface{}{"status": "open"})
}

// RolloutPolicyHandler updates a ring's rollout policy (promotion mode,
// promotion_percent, failure tolerance, observation window, gate_enabled).
// PUT /api/v1/rollout/groups/{id}/policy (admin only)
func RolloutPolicyHandler(w http.ResponseWriter, r *http.Request) {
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
		GateEnabled         *bool    `json:"gate_enabled"`
		PromotionMode       string   `json:"promotion_mode"`
		PromotionPercent    *float64 `json:"promotion_percent"`
		FailureTolerancePct *float64 `json:"failure_tolerance_percent"`
		ObservationMinutes  *int     `json:"observation_minutes"`
		EmptyDependency     *string  `json:"empty_dependency"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid payload", http.StatusBadRequest)
		return
	}
	policy, err := db.GetRolloutPolicy(database, id)
	if err != nil {
		logs.WriteLogFile("RolloutPolicyHandler: DB query error: " + err.Error())
		http.Error(w, "DB query error", http.StatusInternalServerError)
		return
	}
	if req.GateEnabled != nil {
		policy.GateEnabled = *req.GateEnabled
	}
	if req.PromotionMode == "manual" || req.PromotionMode == "automatic" {
		policy.PromotionMode = req.PromotionMode
	}
	if req.PromotionPercent != nil {
		policy.PromotionPercent = *req.PromotionPercent
	}
	if req.FailureTolerancePct != nil {
		policy.FailureTolerancePct = *req.FailureTolerancePct
	}
	if req.ObservationMinutes != nil {
		policy.ObservationMinutes = *req.ObservationMinutes
	}
	if req.EmptyDependency != nil {
		if *req.EmptyDependency != "block" && *req.EmptyDependency != "open" {
			http.Error(w, "empty_dependency must be 'block' or 'open'", http.StatusBadRequest)
			return
		}
		policy.EmptyDependency = *req.EmptyDependency
	}
	if err := db.SaveRolloutPolicy(database, global.AppConfig.Database.Driver, policy); err != nil {
		http.Error(w, "Failed to save policy: "+err.Error(), http.StatusBadRequest)
		return
	}
	_ = db.InsertAudit(database, global.AppConfig.Database.Driver, currentUserEmail(r, database),
		"rollout.policy.update", "group", fmt.Sprintf("Updated rollout policy for ring id=%d (mode=%s, promotion=%.0f%%, empty_dependency=%s)", id, policy.PromotionMode, policy.PromotionPercent, policy.EmptyDependency),
		auth.ClientIP(r, global.AppConfig.WebUI.TrustedProxies))
	writeJSON(w, map[string]interface{}{"status": "updated"})
}

// RolloutDependenciesHandler lists a ring's upstream dependencies.
// GET /api/v1/rollout/groups/{id}/dependencies (read, any authenticated user)
func RolloutDependenciesHandler(w http.ResponseWriter, r *http.Request) {
	database := db.Shared()
	id, ok := parseID(w, r, "id")
	if !ok {
		return
	}
	deps, err := db.ListGroupDependencies(database, id)
	if err != nil {
		logs.WriteLogFile("RolloutDependenciesHandler: DB query error: " + err.Error())
		http.Error(w, "DB query error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, deps)
}

// RolloutDependencyAddHandler adds an upstream dependency edge to a ring,
// rejecting cycles and self-dependencies.
// POST /api/v1/rollout/groups/{id}/dependencies (admin only)
func RolloutDependencyAddHandler(w http.ResponseWriter, r *http.Request) {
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
		DependsOn int64 `json:"depends_on_group_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid payload", http.StatusBadRequest)
		return
	}
	if err := db.AddGroupDependency(database, id, req.DependsOn); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	_ = db.InsertAudit(database, global.AppConfig.Database.Driver, currentUserEmail(r, database),
		"rollout.dependency.add", "group", fmt.Sprintf("Ring id=%d now depends on ring id=%d", id, req.DependsOn),
		auth.ClientIP(r, global.AppConfig.WebUI.TrustedProxies))
	writeJSON(w, map[string]interface{}{"status": "added"})
}

// RolloutDependencyRemoveHandler removes an upstream dependency edge.
// DELETE /api/v1/rollout/groups/{id}/dependencies/{depId} (admin only)
func RolloutDependencyRemoveHandler(w http.ResponseWriter, r *http.Request) {
	database := db.Shared()
	if !auth.IsAdmin(r, database) {
		http.Error(w, "Forbidden: admin only", http.StatusForbidden)
		return
	}
	id, ok := parseID(w, r, "id")
	if !ok {
		return
	}
	depID, ok := parseID(w, r, "depId")
	if !ok {
		return
	}
	if err := db.RemoveGroupDependency(database, id, depID); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	_ = db.InsertAudit(database, global.AppConfig.Database.Driver, currentUserEmail(r, database),
		"rollout.dependency.remove", "group", fmt.Sprintf("Ring id=%d no longer depends on ring id=%d", id, depID),
		auth.ClientIP(r, global.AppConfig.WebUI.TrustedProxies))
	w.WriteHeader(http.StatusNoContent)
}
