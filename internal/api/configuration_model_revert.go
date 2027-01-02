package api

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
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
func ConfigurationModelRevertHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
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

		target, err := store.GetConfigurationModel(dbConn, id)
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
		if store.IsMSSQL(config.Current.Database.Driver) {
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

		// 1. Swap the versions, mark the linked nodes and invalidate the stored gate
		// decisions, in one transaction: a revert is a publication.
		if err := store.RevertConfigurationModel(dbConn, config.Current.Database.Driver, base, activeID, id); err != nil {
			logs.Errorf("[CONFIG][REVERT] %s to version %d: %v", base, id, err)
			http.Error(w, "DB revert error", http.StatusInternalServerError)
			return
		}

		// 2. Audit (gap #7): record the active version that was replaced
		// (before) and the version promoted to active (after).
		uploadedBy := currentUserEmail(r, dbConn)
		_ = store.InsertAuditBeforeAfter(dbConn, config.Current.Database.Driver, uploadedBy, "revert", "configuration_model",
			"Reverted configuration to version: "+base,
			strconv.FormatInt(activeID, 10), strconv.FormatInt(id, 10),
			auth.ClientIP(r, config.Current.WebUI.TrustedProxies))

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"status": "reverted",
			"id":     id,
			"name":   base,
		})
	}
}
