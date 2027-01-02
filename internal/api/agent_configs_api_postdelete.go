package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// AgentConfigsAPIHandlerPostDelete handles POST (add) and DELETE (remove) on /api/v1/agents/{id}/configs. The pool is injected at route registration (OPT6/F24).
func AgentConfigsAPIHandlerPostDelete(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		agentId := r.PathValue("id")
		if agentId == "" {
			http.Error(w, "Missing agent ID", http.StatusBadRequest)
			return
		}

		database := dbConn
		if database == nil {
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}

		// Admin only: this link decides which configuration a node downloads and
		// applies as SYSTEM, so a low-privileged user must not be able to assign or
		// remove configurations on any node. (The route only authenticates; it does
		// not authorize, hence the explicit check below, matching the other mutating
		// handlers.)
		if !auth.IsAdmin(r, database) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}

		driver := config.Current.Database.Driver
		actor := currentUserEmail(r, database)
		ip := auth.ClientIP(r, config.Current.WebUI.TrustedProxies)

		switch r.Method {
		case http.MethodPost, http.MethodDelete:
			if r.Method == http.MethodPost {
				var req struct {
					ConfigurationName string `json:"configuration_name"`
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ConfigurationName == "" {
					http.Error(w, "Missing or invalid configuration name", http.StatusBadRequest)
					return
				}
				// Write the link and bump the config revision in ONE transaction (R10).
				// The increment can no longer fail silently after a committed write: if
				// the bump fails, the write is rolled back, so a config-set change is
				// never committed without an invalidating bump. Because both commit
				// together, a monitor can never record a decision computed on the old
				// link set with the new revision. The bump runs after the write (safe
				// order). See BumpConfigRevisionWith.
				err := store.BumpConfigRevisionWith(database, true, func(tx *sql.Tx) error {
					var err error
					if driver == "sqlite" {
						_, err = tx.Exec(`INSERT OR REPLACE INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`, agentId, req.ConfigurationName)
					} else {
						_, err = tx.Exec(`IF NOT EXISTS (SELECT 1 FROM agent_configurations WHERE agent_id = ? AND configuration_name = ?) INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`, agentId, req.ConfigurationName, agentId, req.ConfigurationName)
					}
					if err != nil {
						return err
					}
					return store.RefreshConfigApplyStateTx(tx, driver, agentId)
				})
				if err != nil {
					http.Error(w, "Error inserting config", http.StatusInternalServerError)
					return
				}
				_ = store.InsertAudit(database, driver, actor, "agent.configuration.assign", "agent",
					fmt.Sprintf("Assigned configuration %q to agent %s", req.ConfigurationName, agentId), ip)
				w.WriteHeader(http.StatusCreated)
			} else {
				var req struct {
					ConfigurationName string `json:"configuration_name"`
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ConfigurationName == "" {
					http.Error(w, "Missing or invalid configuration name", http.StatusBadRequest)
					return
				}
				// See the POST branch: write the unassign and bump the config revision in
				// one transaction (R10).
				err := store.BumpConfigRevisionWith(database, true, func(tx *sql.Tx) error {
					if _, err := tx.Exec(`DELETE FROM agent_configurations WHERE agent_id = ? AND configuration_name = ?`, agentId, req.ConfigurationName); err != nil {
						return err
					}
					return store.RefreshConfigApplyStateTx(tx, driver, agentId)
				})
				if err != nil {
					http.Error(w, "Error deleting config", http.StatusInternalServerError)
					return
				}
				_ = store.InsertAudit(database, driver, actor, "agent.configuration.unassign", "agent",
					fmt.Sprintf("Removed configuration %q from agent %s", req.ConfigurationName, agentId), ip)
				w.WriteHeader(http.StatusNoContent)
			}
		default:
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		}
	}
}
