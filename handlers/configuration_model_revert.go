package handlers

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
)

// ConfigurationModelRevertHandler replaces the active configuration with an
// earlier version, relying on the existing versioning model:
//   - the active version has name == original_name (base);
//   - earlier versions have original_name == base but a versioned name
//     (base-<timestamp>).
//
// Reverting to a version consists of:
//  1. renaming the current active version to an earlier version (base-<ts>);
//  2. promoting the target version to active (name = base, original_name
//     = base), with previous_id pointing to the former active.
//
// The nodes linked to the configuration (via agent_configurations.configuration_name
// = base) are marked needs_recompile=1 / state='pending_apply' so they are
// re-applied on the next cycle.
//
//	POST /api/v1/configuration_models/{id}/revert
func ConfigurationModelRevertHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		http.Error(w, "Invalid id", http.StatusBadRequest)
		return
	}

	dbConn := db.Shared()

	target, err := db.GetConfigurationModel(dbConn, id)
	if err != nil || target == nil || target.OriginalName == nil {
		http.Error(w, "Configuration not found", http.StatusNotFound)
		return
	}

	base := *target.OriginalName
	if target.Name == base {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "already_active", "name": base})
		return
	}

	// Identify the current active version (name == base, original_name == base).
	var activeID int64
	var lookupErr error
	if isMSSQLDriver(global.AppConfig.Database.Driver) {
		lookupErr = dbConn.QueryRow("SELECT TOP 1 id FROM configuration_model WHERE original_name = ? AND name = ? ORDER BY upload_date DESC", base, base).Scan(&activeID)
	} else {
		lookupErr = dbConn.QueryRow("SELECT id FROM configuration_model WHERE original_name = ? AND name = ? ORDER BY upload_date DESC LIMIT 1", base, base).Scan(&activeID)
	}
	if lookupErr != nil {
		http.Error(w, "No active configuration found", http.StatusNotFound)
		return
	}
	if activeID == id {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "already_active", "name": base})
		return
	}

	// 1. Rename the current active version to an earlier version.
	versionName := base + "-" + time.Now().UTC().Format("20060102150405")
	if _, err := dbConn.Exec(`UPDATE configuration_model SET name = ? WHERE id = ?`, versionName, activeID); err != nil {
		http.Error(w, "DB rename error", http.StatusInternalServerError)
		return
	}

	// 2. Promote the target version to the active version.
	if _, err := dbConn.Exec(`UPDATE configuration_model SET name = ?, original_name = ?, previous_id = ? WHERE id = ?`, base, base, activeID, id); err != nil {
		http.Error(w, "DB revert error", http.StatusInternalServerError)
		return
	}

	// 3. Mark the linked nodes for re-application. Pre-enrolled nodes
	// (waiting_for_registration / pending_enroll legacy) stay in
	// pre-enrollment: they are not yet enrolled, so nothing to re-apply.
	_, _ = dbConn.Exec(`UPDATE agents SET needs_recompile = 1, state = 'pending_apply' WHERE agent_id IN (SELECT agent_id FROM agent_configurations WHERE configuration_name = ?) AND LOWER(COALESCE(state, '')) NOT IN ('waiting_for_registration','pending_enroll')`, base)

	// 4. Audit (gap #7 of #95): record the active version that was replaced
	// (before) and the version promoted to active (after).
	uploadedBy := "?"
	if r.Context().Value("userId") != nil {
		if sub, ok := r.Context().Value("userId").(string); ok && sub != "" {
			uploadedBy = sub
		}
	}
	_ = db.InsertAuditBeforeAfter(dbConn, global.AppConfig.Database.Driver, uploadedBy, "revert", "configuration_model",
		"Reverted configuration to version: "+base,
		strconv.FormatInt(activeID, 10), strconv.FormatInt(id, 10),
		auth.ClientIP(r, global.AppConfig.WebUI.TrustedProxies))

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"status": "reverted",
		"id":     id,
		"name":   base,
	})
}
