package handlers

import (
	"encoding/json"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
	"log"
	"net/http"
	"strings"
	"time"
)

// GET /api/v1/agents
func GetAgentsHandler(w http.ResponseWriter, r *http.Request) {
	database := db.Shared()

	// Support for the ?stats option (with or without value), e.g. /api/v1/agents?stats
	if _, statsRequested := r.URL.Query()["stats"]; statsRequested {
		var compliant, failed, pendingEnroll, pendingApply int
		var quarantined, rebootPending, rebootLoop int
		err := database.QueryRow(`
			SELECT
				SUM(CASE WHEN LOWER(COALESCE(state, '')) IN ('success', 'ok') THEN 1 ELSE 0 END) AS compliant,
				SUM(CASE WHEN LOWER(COALESCE(state, '')) = 'failure' THEN 1 ELSE 0 END) AS failed,
				SUM(CASE WHEN LOWER(COALESCE(state, '')) = 'waiting_for_registration' THEN 1 ELSE 0 END) AS pending_enroll,
				SUM(CASE WHEN LOWER(COALESCE(state, '')) = 'pending_apply' THEN 1 ELSE 0 END) AS pending_apply,
				SUM(CASE WHEN reboot_pending = 1 THEN 1 ELSE 0 END) AS reboot_pending,
				SUM(CASE WHEN reboot_loop = 1 THEN 1 ELSE 0 END) AS reboot_loop,
				SUM(CASE WHEN quarantined = 1 THEN 1 ELSE 0 END) AS quarantined
			FROM agents WHERE deleted_at IS NULL`).Scan(&compliant, &failed, &pendingEnroll, &pendingApply, &rebootPending, &rebootLoop, &quarantined)
		if err != nil {
			http.Error(w, "DB stats error", http.StatusInternalServerError)
			return
		}

		// Certificate counters (expired / expiring within X days), driver-aware.
		isMSSQL := isMSSQLDriver(global.AppConfig.Database.Driver)
		expr := certNotAfterExpr(global.AppConfig.Database.Driver)
		nowExpr := "julianday('now')"
		if isMSSQL {
			nowExpr = "GETUTCDATE()"
		}
		certBase := " FROM agents WHERE deleted_at IS NULL AND certificate_notafter IS NOT NULL AND certificate_notafter <> ''"
		cutoff := time.Now().UTC().AddDate(0, 0, 30)

		var certsExpired, certsExpiring int
		if err := database.QueryRow("SELECT COUNT(*)" + certBase + " AND " + expr + " < " + nowExpr).Scan(&certsExpired); err != nil {
			http.Error(w, "DB stats error", http.StatusInternalServerError)
			return
		}
		if isMSSQL {
			if err := database.QueryRow("SELECT COUNT(*)"+certBase+" AND "+expr+" >= "+nowExpr+" AND "+expr+" < ?", cutoff).Scan(&certsExpiring); err != nil {
				http.Error(w, "DB stats error", http.StatusInternalServerError)
				return
			}
		} else {
			if err := database.QueryRow("SELECT COUNT(*)"+certBase+" AND "+expr+" >= "+nowExpr+" AND "+expr+" < julianday(?)", cutoff.Format("2006-01-02 15:04:05")).Scan(&certsExpiring); err != nil {
				http.Error(w, "DB stats error", http.StatusInternalServerError)
				return
			}
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]int{
			"compliant":      compliant,
			"failed":         failed,
			"pending_enroll": pendingEnroll,
			"pending_apply":  pendingApply,
			"certs_expired":  certsExpired,
			"certs_expiring": certsExpiring,
			"reboot_pending": rebootPending,
			"reboot_loop":    rebootLoop,
			"quarantined":    quarantined,
		})
		return
	}

	// Support for the ?count=1 option
	if r.URL.Query().Get("count") == "1" {
		var count int
		err := database.QueryRow("SELECT COUNT(*) FROM agents WHERE deleted_at IS NULL").Scan(&count)
		if err != nil {
			http.Error(w, "DB count error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]int{"count": count})
		return
	}

	// DataTable serverSide mode: the browser sends the draw parameter.
	// We then delegate to the paginated/sorted/search handler.
	if r.URL.Query().Get("draw") != "" {
		ListAgentsDataTableHandler(w, r)
		return
	}

	// Dynamic filtering
	q := `SELECT agent_id, node_name, lcm_version, registration_type, certificate_thumbprint, certificate_subject, certificate_issuer, certificate_notbefore, certificate_notafter, registered_at, last_communication, has_error_last_report, needs_recompile, state, reboot_pending, reboot_pending_since, reboot_requested_by, reboot_loop, reboot_request_count, deleted_at, deleted_by, persistent, maintenance, maintenance_reason, maintenance_since FROM agents WHERE 1=1`
	args := []interface{}{}
	nodeName := r.URL.Query().Get("node_name")
	if nodeName != "" {
		q += " AND node_name = ?"
		args = append(args, nodeName)
	}
	// Persistent node filter: ?persistent=true|false.
	switch r.URL.Query().Get("persistent") {
	case "true":
		q += " AND persistent = 1"
	case "false":
		q += " AND persistent = 0"
	}
	// Trash filter: ?deleted=true lists deleted nodes, otherwise active nodes.
	if r.URL.Query().Get("deleted") == "true" {
		q += " AND deleted_at IS NOT NULL"
	} else {
		q += " AND deleted_at IS NULL"
	}
	hasError := r.URL.Query().Get("has_error_last_report")
	if hasError == "true" {
		q += " AND has_error_last_report = 1"
	} else if hasError == "false" {
		q += " AND has_error_last_report = 0"
	}
	// Reboot filters: ?reboot_pending=true|false, ?reboot_loop=true.
	switch r.URL.Query().Get("reboot_pending") {
	case "true":
		q += " AND reboot_pending = 1"
	case "false":
		q += " AND reboot_pending = 0"
	}
	if r.URL.Query().Get("reboot_loop") == "true" {
		q += " AND reboot_loop = 1"
	}
	for _, rawTag := range r.URL.Query()["tag"] {
		tagKey, tagValue, found := strings.Cut(rawTag, ":")
		if !found || tagKey == "" || tagValue == "" {
			http.Error(w, "Invalid tag filter, expected tag=key:value", http.StatusBadRequest)
			return
		}
		q += " AND EXISTS (SELECT 1 FROM agent_tags at WHERE at.agent_id = agents.agent_id AND at.tag_key = ? AND at.tag_value = ?)"
		args = append(args, tagKey, tagValue)
	}
	rows, err := database.Query(q, args...)
	if err != nil {
		http.Error(w, "DB query error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	agents := []schema.Agent{}
	for rows.Next() {
		var a schema.Agent
		var lcmVersion, registrationType, certificateThumbprint, certificateSubject, certificateIssuer, certificateNotBefore, certificateNotAfter, registeredAt, lastCommunication, state, deletedAt, deletedBy *string
		var hasErrorBool bool
		var needsRecompileBool bool
		var rebootPendingBool, rebootLoopBool, persistentBool bool
		var rebootPendingSince, rebootRequestedBy *string
		var rebootRequestCount int
		var maintenanceReason, maintenanceSince *string
		if err := rows.Scan(&a.AgentId, &a.NodeName, &lcmVersion, &registrationType, &certificateThumbprint, &certificateSubject, &certificateIssuer, &certificateNotBefore, &certificateNotAfter, &registeredAt, &lastCommunication, &hasErrorBool, &needsRecompileBool, &state, &rebootPendingBool, &rebootPendingSince, &rebootRequestedBy, &rebootLoopBool, &rebootRequestCount, &deletedAt, &deletedBy, &persistentBool, &a.Maintenance, &maintenanceReason, &maintenanceSince); err == nil {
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
			tags, tagErr := db.GetAgentTags(database, a.AgentId)
			if tagErr == nil && len(tags) > 0 {
				a.Tags = tags
			}
			if g, gErr := db.ResolveAgentGroup(database, a.AgentId); gErr == nil && g != nil {
				a.Group = g
			}
			a.State = state
			agents = append(agents, a)
		} else {
			log.Printf("[API][DB] Agent skipped, scan error: %v", err)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(agents)
}

// DELETE /api/v1/agents/{id}
// Moves the node to trash (soft delete): the row is kept, marked with
// deleted_at/deleted_by. Reversible via POST /api/v1/agents/{id}/restore.
func DeleteNodeHandler(w http.ResponseWriter, r *http.Request) {
	dbConn := db.Shared()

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

	if err := db.SoftDeleteAgent(dbConn, global.AppConfig.Database.Driver, agentId, deletedBy); err != nil {
		log.Printf("[API][DB] Failed to trash agent %s: %v", agentId, err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	// The node is neutralized: an in-progress compilation becomes stale.
	// (Any recompilation will be triggered again after restoration.)

	// Audit trash operation
	_ = db.InsertAudit(dbConn, global.AppConfig.Database.Driver, deletedBy, "trash", "agent", "Moved agent to trash: "+agentId, "")
	w.WriteHeader(http.StatusOK)
}

// POST /api/v1/agents/{id}/restore
// Takes a node out of the trash (resets deleted_at/deleted_by to NULL).
func RestoreNodeHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	dbConn := db.Shared()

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

	if err := db.RestoreAgent(dbConn, global.AppConfig.Database.Driver, agentId); err != nil {
		log.Printf("[API][DB] Failed to restore agent %s: %v", agentId, err)
		http.Error(w, "DB update error", http.StatusInternalServerError)
		return
	}
	// On return from trash, the node's configuration must be recalculated.
	_, _ = dbConn.Exec(`UPDATE agents SET needs_recompile = 1 WHERE agent_id = ?`, agentId)
	var nodeName string
	_ = dbConn.QueryRow(`SELECT node_name FROM agents WHERE agent_id = ?`, agentId).Scan(&nodeName)
	triggerNodeRecompileAsync(agentId, nodeName)

	deletedBy := currentUserEmail(r, dbConn)
	_ = db.InsertAudit(dbConn, global.AppConfig.Database.Driver, deletedBy, "restore", "agent", "Restored agent from trash: "+agentId, "")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "restored", "agent_id": agentId})
}

// POST /api/v1/agents/{id}/purge
// Permanently deletes a node that is already in the trash, bypassing the
// configured retention period (force purge). Irreversible. Only a trashed node
// can be purged; an active node must first be moved to the trash (then either
// restored or purged now).
func PurgeNodeHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	dbConn := db.Shared()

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

	purged, err := db.PurgeAgent(dbConn, global.AppConfig.Database.Driver, agentId)
	if err != nil {
		log.Printf("[API][DB] Failed to purge agent %s: %v", agentId, err)
		http.Error(w, "DB purge error", http.StatusInternalServerError)
		return
	}
	if !purged {
		http.Error(w, "Agent not found in trash", http.StatusNotFound)
		return
	}

	actor := currentUserEmail(r, dbConn)
	// Purges are destructive and bypass retention: audit them distinctly.
	_ = db.InsertAudit(dbConn, global.AppConfig.Database.Driver, actor, "purge", "agent", "Force-purged node (bypasses retention): "+agentId, "")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "purged", "agent_id": agentId})
}
