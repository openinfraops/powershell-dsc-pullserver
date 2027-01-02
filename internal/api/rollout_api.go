package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// ---------------------------------------------------------------------------
// Progressive rollout (deployment rings / gate) API
// ---------------------------------------------------------------------------

// visibleGate returns the gate as the caller may see it.
//
// R8 (SEC3/F14): the administrator-only fields are blanked for a non-admin role;
// the counts and the gate state stay for everyone. A force or an approval is
// reported only while it is in effect: the columns keep their last value after it
// expires (new version, closed ring), which must not be presented as the current
// situation.
func visibleGate(g store.GroupGate, admin bool) store.GroupGate {
	if !admin {
		g.MissingNodes = ""
		g.ForcedBy, g.ForcedReason = "", ""
		g.ApprovedBy, g.ApprovedReason = "", ""
	}
	if g.State != store.GateStateForcedOpen {
		g.ForcedVersion, g.ForcedAt, g.ForcedBy, g.ForcedReason = "", "", "", ""
	}
	if g.State != store.GateStateOpen || g.ApprovedVersion != g.Version {
		g.ApprovedVersion, g.ApprovedAt, g.ApprovedBy, g.ApprovedReason = "", "", "", ""
	}
	return g
}

// visibleDecision returns what a node of the ring gets now, nil (null in the answer) when
// deployment by group is off: no gate is applied then.
func visibleDecision(database *sql.DB, g schema.Group, enabled bool) (map[string]interface{}, error) {
	if !enabled {
		return nil, nil
	}
	dec, err := store.RingDecision(database, g)
	if err != nil {
		return nil, err
	}
	return map[string]interface{}{
		"blocked": dec.Blocked,
		"state":   dec.State,
		"reason":  dec.Reason,
		// The decision waits for a new evaluation: the next request of a node, or the
		// monitor, makes it.
		"outdated": dec.Outdated,
	}, nil
}

// gateAnswer is the last evaluation of a ring stored by the monitor, as visibleGate returns it.
func gateAnswer(gate store.GroupGate) map[string]interface{} {
	return map[string]interface{}{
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
		// Item 6 — manual promotion approval. approval_pending is derived
		// (the ring is waiting for an administrator to release it); the
		// approved_by/approved_reason are administrator-only (R8).
		"approved_version": gate.ApprovedVersion,
		"approved_by":      gate.ApprovedBy,
		"approved_at":      gate.ApprovedAt,
		"approved_reason":  gate.ApprovedReason,
		"approval_pending": gate.State == store.GateStateManualWait,
	}
}

// RolloutOverviewHandler returns the read-only rollout tracking state: the
// master switch plus, for every deployment ring, its policy, gate state,
// progress and dependency edges. Readable by any authenticated user (the
// tracking screen is visible to the `user` role); actions are admin only. The
// store is injected at route registration (OPT6/F24).
//
//	GET /api/v1/rollout
func RolloutOverviewHandler(s *store.RolloutStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		database := s.DB()
		// R8 (SEC3/F14): the read-only rollout overview is visible to any
		// authenticated user, but some gate fields are administrator-only. A role
		// that is not admin still needs the counts and the state for the tracking
		// screen; it must not see an administrator's identity or the raw node names.
		admin := auth.IsAdmin(r, database)
		groups, err := s.ListGroups()
		if err != nil {
			logs.Errorf("RolloutOverviewHandler: DB query error: %s", err.Error())
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}
		enabled, err := store.RolloutSwitch(database)
		if err != nil {
			internalError(w, r, "rollout: read the switch", err)
			return
		}
		paused, err := store.RolloutPauseSwitch(database)
		if err != nil {
			internalError(w, r, "rollout: read the pause", err)
			return
		}
		out := []map[string]interface{}{}
		for _, g := range groups {
			// Quarantine (id=-1) holds untagged nodes (R3): it is a membership /
			// serving policy, not a deployment ring. It is therefore excluded from
			// the rollout overview (the "deployment lots" screen).
			if g.Quarantine {
				continue
			}
			gate, _ := s.GetGroupGate(g.ID)
			gate = visibleGate(gate, admin)
			decision, err := visibleDecision(database, g, enabled)
			if err != nil {
				internalError(w, r, "rollout: decision of a ring", err)
				return
			}
			policy, _ := s.GetRolloutPolicy(g.ID)
			progress, _ := s.ComputeGroupProgress(g.ID)
			deps, _ := s.ListGroupDependencies(g.ID)
			dependents, _ := s.ListGroupDependents(g.ID)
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
				// What a node of the ring gets now. "gate" below is the last evaluation
				// stored by the monitor, which can differ (#42).
				"decision": decision,
				"gate":     gateAnswer(gate),
				"progress": map[string]interface{}{
					"total":     progress.Total,
					"applied":   progress.Applied,
					"validated": progress.Validated,
					"failed":    progress.Failed,
					"missing":   progress.Missing,
					// Pre-enrolled nodes do not count toward the ring's
					// denominator (item 5). The count is public; the names are
					// admin only, mirroring missing_nodes.
					"not_enrolled": progress.NotEnrolled,
					"not_enrolled_names": func() []string {
						if !admin {
							return []string{}
						}
						return progress.NotEnrolledNames
					}(),
					// Newly registered nodes that have not reported yet: not counted
					// either, names for administrators only.
					"awaiting_first_report": progress.AwaitingFirstReport,
					"awaiting_first_report_names": func() []string {
						if !admin {
							return []string{}
						}
						return progress.AwaitingFirstReportNames
					}(),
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
}

// RolloutPauseHandler sets or clears the global deploy-by-group pause (Partie
// B.2). When paused, the rollout is suspended for every ring (a clean stop)
// without opening the gate or clearing the membership. Admin only.
//
//	PUT /api/v1/rollout/pause, body {"paused": true|false}
func RolloutPauseHandler(s *store.RolloutStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		database := s.DB()
		if !auth.IsAdmin(r, database) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}
		var req struct {
			Paused *bool `json:"paused"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Invalid payload", http.StatusBadRequest)
			return
		}
		if req.Paused == nil { // never taken for "false": this would end the pause (#140)
			http.Error(w, "paused is required: true or false", http.StatusBadRequest)
			return
		}
		paused := *req.Paused
		if !paused && refuseOutsideConsole(w, r, database) {
			return
		}
		rolloutSwitchesMu.Lock()
		err := s.SetGroupDeploymentPaused(paused)
		rolloutSwitchesMu.Unlock()
		if err != nil {
			internalError(w, r, "rollout: set pause", err)
			return
		}
		actor := currentUserEmail(r, database)
		action := "rollout.pause"
		if !paused {
			action = "rollout.resume"
		}
		_ = store.InsertAudit(database, config.Current.Database.Driver, actor, action, "deployment",
			fmt.Sprintf("Global rollout pause set to %v", paused),
			auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
		writeJSON(w, map[string]interface{}{"paused": paused})
	}
}

// RolloutGateEventsHandler returns the append-only gate history for a group.
//
//	GET /api/v1/rollout/gates/{id}/events (read, any authenticated user)
func RolloutGateEventsHandler(s *store.RolloutStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		database := s.DB()
		// R8 (SEC3/F14): the gate history is readable by any authenticated user,
		// but it records who acted and why. A non-admin role gets only the event
		// type, the gate state (version/percent) and the timestamp; the actor and
		// the reason are dropped.
		admin := auth.IsAdmin(r, database)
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
		events, err := s.ListGroupGateEvents(id, limit)
		if err != nil {
			logs.Errorf("RolloutGateEventsHandler: DB query error: %s", err.Error())
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}
		if !admin {
			sanitized := make([]map[string]interface{}, 0, len(events))
			for _, e := range events {
				sanitized = append(sanitized, map[string]interface{}{
					"ID":        e.ID,
					"GroupID":   e.GroupID,
					"Action":    e.Action,
					"Version":   e.Version,
					"Percent":   e.Percent,
					"CreatedAt": e.CreatedAt,
				})
			}
			writeJSON(w, sanitized)
			return
		}
		writeJSON(w, events)
	}
}

// RolloutGateForceHandler opens a ring's gate for the current version (version
// scoped), with a mandatory justification. It overrides a dependency or a manual
// promotion gate for that version only.
//
//	POST /api/v1/rollout/gates/{id}/force (admin only)
func RolloutGateForceHandler(s *store.RolloutStore) http.HandlerFunc {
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
		var req struct {
			Reason string `json:"reason"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Invalid payload", http.StatusBadRequest)
			return
		}
		if err := s.ForceGroupGateOpen(id, currentUserEmail(r, database), req.Reason); err != nil {
			if errors.Is(err, store.ErrGatePublishedMeanwhile) {
				conflictError(w, r, "rollout: force gate", err)
				return
			}
			badRequestError(w, r, "rollout: force gate", err)
			return
		}
		writeJSON(w, map[string]interface{}{"status": "forced_open"})
	}
}

// RolloutGateApproveHandler releases a manual-promotion ring (promotion_mode =
// manual) for the current version. It is the planned, auditable analogue of the
// emergency Force open: unlike a force it only succeeds when a fresh evaluation
// returns manual_wait (dependencies satisfied, observation window elapsed, not
// frozen/paused). Anything else is answered 409 with the caller redirected to
// the Force path.
//
//	POST /api/v1/rollout/gates/{id}/approve (admin only), body {"reason":"..."}
func RolloutGateApproveHandler(s *store.RolloutStore) http.HandlerFunc {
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
		var req struct {
			Reason string `json:"reason"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Invalid payload", http.StatusBadRequest)
			return
		}
		if err := s.ApproveGroupGate(id, currentUserEmail(r, database), req.Reason); err != nil {
			if errors.Is(err, store.ErrGateNotManualWait) || errors.Is(err, store.ErrGateEmptyRing) || errors.Is(err, store.ErrGatePublishedMeanwhile) {
				conflictError(w, r, "rollout: approve gate", err)
				return
			}
			badRequestError(w, r, "rollout: approve gate", err)
			return
		}
		writeJSON(w, map[string]interface{}{"status": "approved"})
	}
}

// RolloutGateUnapproveHandler recalls a manual promotion approval for the current
// version. It is refused (409) when the approval is no longer active for the
// current version, or when at least one node of the ring has already been served
// that version since the approval (the release cannot be recalled — use Freeze to
// stop further nodes; the number of affected nodes is returned).
//
//	POST /api/v1/rollout/gates/{id}/unapprove (admin only), body {"reason":"..."}
func RolloutGateUnapproveHandler(s *store.RolloutStore) http.HandlerFunc {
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
		var req struct {
			Reason string `json:"reason"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Invalid payload", http.StatusBadRequest)
			return
		}
		if err := s.UndoApprovalGroupGate(id, currentUserEmail(r, database), req.Reason); err != nil {
			if errors.Is(err, store.ErrGateNoActiveApproval) {
				conflictError(w, r, "rollout: unapprove gate", err)
				return
			}
			var servedErr *store.ApprovalServedError
			if errors.As(err, &servedErr) {
				conflictError(w, r, "rollout: unapprove gate",
					fmt.Errorf("cannot recall the version: %d node(s) already served it since approval (use Freeze to stop further nodes)", servedErr.Count))
				return
			}
			badRequestError(w, r, "rollout: unapprove gate", err)
			return
		}
		writeJSON(w, map[string]interface{}{"status": "unapproved"})
	}
}

// RolloutGateFreezeHandler freezes a ring's gate: its nodes stop receiving new
// configurations until an admin unfreezes it. Mandatory justification.
//
//	POST /api/v1/rollout/gates/{id}/freeze (admin only)
func RolloutGateFreezeHandler(s *store.RolloutStore) http.HandlerFunc {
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
		var req struct {
			Reason string `json:"reason"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Invalid payload", http.StatusBadRequest)
			return
		}
		if err := s.FreezeGroupGate(id, currentUserEmail(r, database), req.Reason); err != nil {
			badRequestError(w, r, "rollout: freeze gate", err)
			return
		}
		writeJSON(w, map[string]interface{}{"status": "frozen"})
	}
}

// RolloutGateUnfreezeHandler clears a manual freeze, returning the ring to
// automatic gate evaluation.
//
//	POST /api/v1/rollout/gates/{id}/unfreeze (admin only)
func RolloutGateUnfreezeHandler(s *store.RolloutStore) http.HandlerFunc {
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
		var req struct {
			Reason string `json:"reason"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Invalid payload", http.StatusBadRequest)
			return
		}
		if err := s.UnfreezeGroupGate(id, currentUserEmail(r, database), req.Reason); err != nil {
			badRequestError(w, r, "rollout: unfreeze gate", err)
			return
		}
		// The ring is not necessarily open: report the state it has without the
		// freeze.
		gate, err := store.GetGroupGate(database, id)
		if err != nil {
			logs.Errorf("rollout: read gate after unfreeze: %v", err)
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]interface{}{"status": gate.State})
	}
}

// RolloutPolicyHandler updates a ring's rollout policy (promotion mode,
// promotion_percent, failure tolerance, observation window, gate_enabled).
//
//	PUT /api/v1/rollout/groups/{id}/policy (admin only)
func RolloutPolicyHandler(s *store.RolloutStore) http.HandlerFunc {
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
		policy, err := s.GetRolloutPolicy(id)
		if err != nil {
			logs.Errorf("RolloutPolicyHandler: DB query error: %s", err.Error())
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
		if err := s.SaveRolloutPolicy(policy); err != nil {
			badRequestError(w, r, "rollout: save policy", err)
			return
		}
		_ = store.InsertAudit(database, config.Current.Database.Driver, currentUserEmail(r, database),
			"rollout.policy.update", "group", fmt.Sprintf("Updated rollout policy for ring id=%d (mode=%s, promotion=%.0f%%, empty_dependency=%s)", id, policy.PromotionMode, policy.PromotionPercent, policy.EmptyDependency),
			auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
		writeJSON(w, map[string]interface{}{"status": "updated"})
	}
}

// RolloutDependenciesHandler lists a ring's upstream dependencies.
//
//	GET /api/v1/rollout/groups/{id}/dependencies (read, any authenticated user)
func RolloutDependenciesHandler(s *store.RolloutStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r, "id")
		if !ok {
			return
		}
		deps, err := s.ListGroupDependencies(id)
		if err != nil {
			logs.Errorf("RolloutDependenciesHandler: DB query error: %s", err.Error())
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}
		writeJSON(w, deps)
	}
}

// RolloutDependencyAddHandler adds an upstream dependency edge to a ring,
// rejecting cycles and self-dependencies.
//
//	POST /api/v1/rollout/groups/{id}/dependencies (admin only)
func RolloutDependencyAddHandler(s *store.RolloutStore) http.HandlerFunc {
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
		var req struct {
			DependsOn int64 `json:"depends_on_group_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Invalid payload", http.StatusBadRequest)
			return
		}
		if err := s.AddGroupDependency(id, req.DependsOn); err != nil {
			badRequestError(w, r, "rollout: add dependency", err)
			return
		}
		_ = store.InsertAudit(database, config.Current.Database.Driver, currentUserEmail(r, database),
			"rollout.dependency.add", "group", fmt.Sprintf("Ring id=%d now depends on ring id=%d", id, req.DependsOn),
			auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
		writeJSON(w, map[string]interface{}{"status": "added"})
	}
}

// RolloutDependencyRemoveHandler removes an upstream dependency edge.
//
//	DELETE /api/v1/rollout/groups/{id}/dependencies/{depId} (admin only)
func RolloutDependencyRemoveHandler(s *store.RolloutStore) http.HandlerFunc {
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
		depID, ok := parseID(w, r, "depId")
		if !ok {
			return
		}
		if err := s.RemoveGroupDependency(id, depID); err != nil {
			badRequestError(w, r, "rollout: remove dependency", err)
			return
		}
		_ = store.InsertAudit(database, config.Current.Database.Driver, currentUserEmail(r, database),
			"rollout.dependency.remove", "group", fmt.Sprintf("Ring id=%d no longer depends on ring id=%d", id, depID),
			auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
		w.WriteHeader(http.StatusNoContent)
	}
}
