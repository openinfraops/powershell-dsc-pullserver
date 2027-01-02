package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/dsc"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// agentsFlow carries the request context for the agents list handler so each
// supported output mode (?stats, ?count=1, DataTable, dynamic list) can be a
// focused step (F23: pure extraction, no logic change).
type agentsFlow struct {
	w  http.ResponseWriter
	r  *http.Request
	db *sql.DB
}

// handleStats writes the agent compliance/certificate/reboot counters for the
// ?stats option.
func (f *agentsFlow) handleStats() {
	database := f.db
	var compliant, failed, pendingEnroll, pendingApply, pendingConfig int
	var quarantined, rebootPending, rebootLoop int
	// A SUM without a row is NULL, not 0.
	err := database.QueryRow(`
			SELECT
				COALESCE(SUM(CASE WHEN config_apply_state = 'applied' AND LOWER(COALESCE(state, '')) IN ('success', 'ok') THEN 1 ELSE 0 END), 0) AS compliant,
				COALESCE(SUM(CASE WHEN LOWER(COALESCE(state, '')) = 'failure' THEN 1 ELSE 0 END), 0) AS failed,
				COALESCE(SUM(CASE WHEN LOWER(COALESCE(state, '')) = 'waiting_for_registration' THEN 1 ELSE 0 END), 0) AS pending_enroll,
				COALESCE(SUM(CASE WHEN LOWER(COALESCE(state, '')) = 'pending_apply' THEN 1 ELSE 0 END), 0) AS pending_apply,
				COALESCE(SUM(CASE WHEN config_apply_state = 'pending' THEN 1 ELSE 0 END), 0) AS pending_config,
				COALESCE(SUM(CASE WHEN reboot_pending = 1 THEN 1 ELSE 0 END), 0) AS reboot_pending,
				COALESCE(SUM(CASE WHEN reboot_loop = 1 THEN 1 ELSE 0 END), 0) AS reboot_loop,
				COALESCE(SUM(CASE WHEN quarantined = 1 THEN 1 ELSE 0 END), 0) AS quarantined
			FROM agents WHERE deleted_at IS NULL`).Scan(&compliant, &failed, &pendingEnroll, &pendingApply, &pendingConfig, &rebootPending, &rebootLoop, &quarantined)
	if err != nil {
		slog.Error("agent stats: counters", "error", err)
		http.Error(f.w, "DB stats error", http.StatusInternalServerError)
		return
	}

	// One status per node (C6): these counters add up to the number of nodes. The
	// older keys above are kept for API compatibility only.
	statuses, err := store.DeploymentStatuses(database, time.Now().UTC(), store.DefaultSilentAfter)
	if err != nil {
		slog.Error("agent stats: deployment status", "error", err)
	}
	deployment := map[string]int{}
	for _, s := range store.AllDeploymentStatuses {
		deployment["deployment_"+s] = 0
	}
	for _, d := range statuses {
		deployment["deployment_"+d.Status]++
	}

	// Certificate counters (expired / expiring within X days), driver-aware.
	isMSSQL := store.IsMSSQL(config.Current.Database.Driver)
	expr := certNotAfterExpr(config.Current.Database.Driver)
	nowExpr := "julianday('now')"
	if isMSSQL {
		nowExpr = "GETUTCDATE()"
	}
	certBase := " FROM agents WHERE deleted_at IS NULL AND certificate_notafter IS NOT NULL AND certificate_notafter <> ''"
	cutoff := time.Now().UTC().AddDate(0, 0, 30)

	var certsExpired, certsExpiring int
	if err := database.QueryRow("SELECT COUNT(*)" + certBase + " AND " + expr + " < " + nowExpr).Scan(&certsExpired); err != nil {
		http.Error(f.w, "DB stats error", http.StatusInternalServerError)
		return
	}
	if isMSSQL {
		if err := database.QueryRow("SELECT COUNT(*)"+certBase+" AND "+expr+" >= "+nowExpr+" AND "+expr+" < ?", cutoff).Scan(&certsExpiring); err != nil {
			http.Error(f.w, "DB stats error", http.StatusInternalServerError)
			return
		}
	} else {
		if err := database.QueryRow("SELECT COUNT(*)"+certBase+" AND "+expr+" >= "+nowExpr+" AND "+expr+" < julianday(?)", cutoff.Format("2006-01-02 15:04:05")).Scan(&certsExpiring); err != nil {
			http.Error(f.w, "DB stats error", http.StatusInternalServerError)
			return
		}
	}

	f.w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(f.w).Encode(mergeCounters(deployment, map[string]int{
		"compliant":      compliant,
		"failed":         failed,
		"pending_enroll": pendingEnroll,
		"pending_apply":  pendingApply,
		"pending_config": pendingConfig,
		"certs_expired":  certsExpired,
		"certs_expiring": certsExpiring,
		"reboot_pending": rebootPending,
		"reboot_loop":    rebootLoop,
		"quarantined":    quarantined,
	}))
}

// mergeCounters adds the entries of b to a (every counter stays a flat integer, so
// existing clients that decode the response as map[string]int keep working).
func mergeCounters(a, b map[string]int) map[string]int {
	for k, v := range b {
		a[k] = v
	}
	return a
}

// handleCount writes the count of active nodes for the ?count=1 option.
func (f *agentsFlow) handleCount() {
	var count int
	err := f.db.QueryRow("SELECT COUNT(*) FROM agents WHERE deleted_at IS NULL").Scan(&count)
	if err != nil {
		http.Error(f.w, "DB count error", http.StatusInternalServerError)
		return
	}
	f.w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(f.w).Encode(map[string]int{"count": count})
}

// buildAgentListQuery assembles the dynamically-filtered SELECT and its args for
// the agent list. It writes a response and returns ok=false on an invalid tag
// filter.
func (f *agentsFlow) buildAgentListQuery() (string, []interface{}, bool) {
	q := `SELECT agent_id, internal_dsc_id, node_name, lcm_version, registration_type, certificate_thumbprint, certificate_subject, certificate_issuer, certificate_notbefore, certificate_notafter, registered_at, last_communication, has_error_last_report, needs_recompile, state, config_apply_state, config_apply_checked_at, reboot_pending, reboot_pending_since, reboot_requested_by, reboot_loop, reboot_request_count, deleted_at, deleted_by, persistent, maintenance, maintenance_reason, maintenance_since FROM agents WHERE 1=1`
	args := []interface{}{}
	nodeName := f.r.URL.Query().Get("node_name")
	if nodeName != "" {
		q += " AND node_name = ?"
		args = append(args, nodeName)
	}
	// Persistent node filter: ?persistent=true|false.
	switch f.r.URL.Query().Get("persistent") {
	case "true":
		q += " AND persistent = 1"
	case "false":
		q += " AND persistent = 0"
	}
	// Trash filter: ?deleted=true lists deleted nodes, otherwise active nodes.
	if f.r.URL.Query().Get("deleted") == "true" {
		q += " AND deleted_at IS NOT NULL"
	} else {
		q += " AND deleted_at IS NULL"
	}
	hasError := f.r.URL.Query().Get("has_error_last_report")
	if hasError == "true" {
		q += " AND has_error_last_report = 1"
	} else if hasError == "false" {
		q += " AND has_error_last_report = 0"
	}
	// Reboot filters: ?reboot_pending=true|false, ?reboot_loop=true.
	switch f.r.URL.Query().Get("reboot_pending") {
	case "true":
		q += " AND reboot_pending = 1"
	case "false":
		q += " AND reboot_pending = 0"
	}
	if f.r.URL.Query().Get("reboot_loop") == "true" {
		q += " AND reboot_loop = 1"
	}
	// Deployment-status filter (2.0.0-rc3): ?config_apply_state=applied|pending|
	// failed|unknown, and ?config_apply_state=not_applied matches everything that
	// is not currently applied.
	switch f.r.URL.Query().Get("config_apply_state") {
	case "applied", "pending", "failed", "unknown":
		q += " AND config_apply_state = ?"
		args = append(args, f.r.URL.Query().Get("config_apply_state"))
	case "not_applied":
		q += " AND config_apply_state <> 'applied'"
	}
	for _, rawTag := range f.r.URL.Query()["tag"] {
		tagKey, tagValue, found := strings.Cut(rawTag, ":")
		if !found || tagKey == "" || tagValue == "" {
			http.Error(f.w, "Invalid tag filter, expected tag=key:value", http.StatusBadRequest)
			return "", nil, false
		}
		q += " AND EXISTS (SELECT 1 FROM agent_tags at WHERE at.agent_id = agents.agent_id AND at.tag_key = ? AND at.tag_value = ?)"
		args = append(args, tagKey, tagValue)
	}
	return q, args, true
}

// scanAgentRow scans a single agent row and enriches it with its tags and
// effective group. It returns ok=false when the row could not be scanned.
func (f *agentsFlow) scanAgentRow(rows *sql.Rows) (schema.Agent, bool) {
	var a schema.Agent
	var lcmVersion, registrationType, certificateThumbprint, certificateSubject, certificateIssuer, certificateNotBefore, certificateNotAfter, registeredAt, lastCommunication, state, configApplyState, configApplyCheckedAt, deletedAt, deletedBy *string
	var hasErrorBool bool
	var needsRecompileBool bool
	var rebootPendingBool, rebootLoopBool, persistentBool bool
	var rebootPendingSince, rebootRequestedBy *string
	var rebootRequestCount int
	var maintenanceReason, maintenanceSince *string
	if err := rows.Scan(&a.AgentId, &a.InternalDscID, &a.NodeName, &lcmVersion, &registrationType, &certificateThumbprint, &certificateSubject, &certificateIssuer, &certificateNotBefore, &certificateNotAfter, &registeredAt, &lastCommunication, &hasErrorBool, &needsRecompileBool, &state, &configApplyState, &configApplyCheckedAt, &rebootPendingBool, &rebootPendingSince, &rebootRequestedBy, &rebootLoopBool, &rebootRequestCount, &deletedAt, &deletedBy, &persistentBool, &a.Maintenance, &maintenanceReason, &maintenanceSince); err != nil {
		slog.Error(fmt.Sprintf("[API][DB] Agent skipped, scan error: %v", err))
		return a, false
	}
	// For DataTables, return the expected fields even when empty
	empty := ""
	a.LCMVersion = lcmVersion
	if a.LCMVersion == nil {
		a.LCMVersion = &empty
	}
	a.RegistrationType = registrationType
	if a.RegistrationType == nil {
		a.RegistrationType = &empty
	}
	a.CertificateThumbprint = certificateThumbprint
	if a.CertificateThumbprint == nil {
		a.CertificateThumbprint = &empty
	}
	a.CertificateSubject = certificateSubject
	if a.CertificateSubject == nil {
		a.CertificateSubject = &empty
	}
	a.CertificateIssuer = certificateIssuer
	if a.CertificateIssuer == nil {
		a.CertificateIssuer = &empty
	}
	a.CertificateNotBefore = certificateNotBefore
	if a.CertificateNotBefore == nil {
		a.CertificateNotBefore = &empty
	}
	a.CertificateNotAfter = certificateNotAfter
	if a.CertificateNotAfter == nil {
		a.CertificateNotAfter = &empty
	}
	a.RegisteredAt = registeredAt
	if a.RegisteredAt == nil {
		a.RegisteredAt = &empty
	}
	// Correction for last_communication
	if lastCommunication != nil {
		a.LastCommunication = *lastCommunication
	} else {
		a.LastCommunication = empty
	}
	a.HasErrorLastReport = hasErrorBool
	a.NeedsRecompile = needsRecompileBool
	a.RebootPending = rebootPendingBool
	a.RebootPendingSince = rebootPendingSince
	a.RebootRequestedBy = rebootRequestedBy
	a.RebootLoop = rebootLoopBool
	a.RebootRequestCount = rebootRequestCount
	a.Persistent = persistentBool
	a.MaintenanceReason = maintenanceReason
	a.MaintenanceSince = maintenanceSince
	a.DeletedAt = deletedAt
	a.DeletedBy = deletedBy
	tags, tagErr := store.GetAgentTags(f.db, a.AgentId)
	if tagErr == nil && len(tags) > 0 {
		a.Tags = tags
	}
	if g, gErr := store.ResolveAgentGroup(f.db, a.AgentId); gErr == nil && g != nil {
		a.Group = g
	}
	a.State = state
	a.ConfigApplyState = configApplyState
	a.ConfigApplyCheckedAt = configApplyCheckedAt
	return a, true
}

// handleList writes the dynamically-filtered agent list, enriching each row with
// its tags and effective group.
func (f *agentsFlow) handleList() {
	q, args, ok := f.buildAgentListQuery()
	if !ok {
		return
	}
	rows, err := f.db.Query(q, args...)
	if err != nil {
		http.Error(f.w, "DB query error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	agents := []schema.Agent{}
	for rows.Next() {
		if a, ok := f.scanAgentRow(rows); ok {
			agents = append(agents, a)
		}
	}
	rows.Close()
	if statuses, err := store.DeploymentStatuses(f.db, time.Now().UTC(), store.DefaultSilentAfter); err == nil {
		for i := range agents {
			if d, ok := statuses[agents[i].AgentId]; ok {
				agents[i].Deployment = d
			}
		}
	} else {
		slog.Error("agent list: deployment status", "error", err)
	}
	if pending, err := store.ListPendingReregistrations(f.db); err == nil {
		for i := range agents {
			agents[i].PendingReregistration = pending[agents[i].AgentId]
		}
	} else {
		slog.Error("agent list: pending re-registrations", "error", err)
	}
	f.w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(f.w).Encode(agents)
}

// GetAgentsHandler handles GET /api/v1/agents. It supports:
//   - ?stats (agent compliance / certificate / reboot counters),
//   - ?count=1 (count of active nodes),
//   - ?draw=... (DataTable serverSide mode, delegated to the paginated handler),
//   - otherwise the dynamically-filtered agent list.
func GetAgentsHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		f := &agentsFlow{w: w, r: r, db: dbConn}

		// Support for the ?stats option (with or without value), e.g. /api/v1/agents?stats
		if _, statsRequested := r.URL.Query()["stats"]; statsRequested {
			f.handleStats()
			return
		}

		// Support for the ?count=1 option
		if r.URL.Query().Get("count") == "1" {
			f.handleCount()
			return
		}

		// DataTable serverSide mode: the browser sends the draw parameter.
		// We then delegate to the paginated/sorted/search handler.
		if r.URL.Query().Get("draw") != "" {
			ListAgentsDataTableHandler(dbConn)(w, r)
			return
		}

		f.handleList()
	}
}

// DELETE /api/v1/agents/{id}
// Moves the node to trash (soft delete): the row is kept, marked with
// deleted_at/deleted_by. Reversible via POST /api/v1/agents/{id}/restore.
func DeleteNodeHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		agentId := r.PathValue("id")
		if agentId == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		// Verifies the node exists and is not already in trash.
		var exists int
		if err := dbConn.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = ? AND deleted_at IS NULL`, agentId).Scan(&exists); err != nil || exists == 0 {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		deletedBy := currentUserEmail(r, dbConn)

		if err := store.SoftDeleteAgent(dbConn, config.Current.Database.Driver, agentId, deletedBy); err != nil {
			slog.Error(fmt.Sprintf("[API][DB] Failed to trash agent %s: %v", agentId, err))
			w.WriteHeader(http.StatusInternalServerError)
			return
		}

		// The node is neutralized: an in-progress compilation becomes stale.
		// (Any recompilation will be triggered again after restoration.)

		// Audit trash operation
		_ = store.InsertAudit(dbConn, config.Current.Database.Driver, deletedBy, "trash", "agent", "Moved agent to trash: "+agentId, auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
		w.WriteHeader(http.StatusOK)
	}
}

// POST /api/v1/agents/{id}/restore
// Takes a node out of the trash (resets deleted_at/deleted_by to NULL).
func RestoreNodeHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}

		agentId := r.PathValue("id")
		if agentId == "" {
			http.Error(w, "Missing agent ID", http.StatusBadRequest)
			return
		}

		var exists int
		if err := dbConn.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = ? AND deleted_at IS NOT NULL`, agentId).Scan(&exists); err != nil || exists == 0 {
			http.Error(w, "Agent not found in trash", http.StatusNotFound)
			return
		}

		if err := store.RestoreAgent(dbConn, config.Current.Database.Driver, agentId); err != nil {
			slog.Error(fmt.Sprintf("[API][DB] Failed to restore agent %s: %v", agentId, err))
			http.Error(w, "DB update error", http.StatusInternalServerError)
			return
		}
		// On return from trash, the node's configuration must be recalculated.
		if _, err := dbConn.Exec(`UPDATE agents SET needs_recompile = 1 WHERE agent_id = ?`, agentId); err != nil {
			slog.Error(fmt.Sprintf("[API][RESTORE] Error marking %s for recompilation: %v", agentId, err))
		}
		var nodeName string
		found, err := store.QueryOptional(dbConn.QueryRow(`SELECT node_name FROM agents WHERE agent_id = ?`, agentId), &nodeName)
		if err != nil {
			slog.Error(fmt.Sprintf("[API][RESTORE] Error reading node_name for %s: %v", agentId, err))
			http.Error(w, "DB read error", http.StatusInternalServerError)
			return
		}
		if found {
			dsc.TriggerNodeRecompileAsync(dbConn, agentId, nodeName)
		} else {
			slog.Warn(fmt.Sprintf("[API][RESTORE] agent %s no longer present after restore; skipping recompile", agentId))
		}

		deletedBy := currentUserEmail(r, dbConn)
		_ = store.InsertAudit(dbConn, config.Current.Database.Driver, deletedBy, "restore", "agent", "Restored agent from trash: "+agentId, auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "restored", "agent_id": agentId})
	}
}

// POST /api/v1/agents/{id}/purge
// Permanently deletes a node that is already in the trash, bypassing the
// configured retention period (force purge). Irreversible. Only a trashed node
// can be purged; an active node must first be moved to the trash (then either
// restored or purged now).
func PurgeNodeHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}

		agentId := r.PathValue("id")
		if agentId == "" {
			http.Error(w, "Missing agent ID", http.StatusBadRequest)
			return
		}

		var inTrash int
		if err := dbConn.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = ? AND deleted_at IS NOT NULL`, agentId).Scan(&inTrash); err != nil || inTrash == 0 {
			http.Error(w, "Agent not found in trash", http.StatusNotFound)
			return
		}

		purged, err := store.PurgeAgent(dbConn, config.Current.Database.Driver, agentId)
		if err != nil {
			slog.Error(fmt.Sprintf("[API][DB] Failed to purge agent %s: %v", agentId, err))
			http.Error(w, "DB purge error", http.StatusInternalServerError)
			return
		}
		if !purged {
			http.Error(w, "Agent not found in trash", http.StatusNotFound)
			return
		}

		actor := currentUserEmail(r, dbConn)
		// Purges are destructive and bypass retention: audit them distinctly.
		_ = store.InsertAudit(dbConn, config.Current.Database.Driver, actor, "purge", "agent", "Force-purged node (bypasses retention): "+agentId, auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "purged", "agent_id": agentId})
	}
}
