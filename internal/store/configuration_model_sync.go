package store

import (
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/service"
)

// ImportCompiledConfigurations stores generated MOFs using the same history contract as web uploads.
func ImportCompiledConfigurations(database *sql.DB, compiled []service.CompiledConfiguration) (int, error) {
	return ImportCompiledConfigurationsAndAssign(database, compiled, nil)
}

func ImportCompiledConfigurationsAndAssign(database *sql.DB, compiled []service.CompiledConfiguration, nodeAgentIDs map[string]string) (int, error) {
	changed := 0
	tx, err := database.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	assignedAgentIDs := make(map[string]bool)
	for _, config := range compiled {
		name := strings.ToLower(strings.TrimSpace(config.Name))
		if agentID := nodeAgentIDs[name]; agentID != "" && !assignedAgentIDs[agentID] {
			if _, err := tx.Exec(`DELETE FROM agent_configurations WHERE agent_id = ?`, agentID); err != nil {
				return 0, err
			}
			assignedAgentIDs[agentID] = true
		}
	}

	for _, config := range compiled {
		name := strings.ToLower(strings.TrimSpace(config.Name))
		if name == "" || len(config.Data) == 0 {
			return 0, fmt.Errorf("invalid compiled configuration")
		}

		var existingID int64
		var existingMof []byte
		var uploadDate string
		err = tx.QueryRow(`SELECT id, mof_file, upload_date FROM configuration_model WHERE name = ?`, name).Scan(&existingID, &existingMof, &uploadDate)
		if err != nil && err != sql.ErrNoRows {
			return 0, err
		}
		contentChanged := err == sql.ErrNoRows || string(existingMof) != string(config.Data)
		if contentChanged {
			var previousID interface{}
			if err == nil {
				versionName := name + "-" + time.Now().UTC().Format("20060102_150405.000")
				if _, err := tx.Exec(`UPDATE configuration_model SET name = ? WHERE id = ?`, versionName, existingID); err != nil {
					return 0, err
				}
				previousID = existingID
			}
			if _, err := tx.Exec(`INSERT INTO configuration_model (name, original_name, previous_id, uploaded_by, mof_file, mof_sha256) VALUES (?, ?, ?, ?, ?, ?)`, name, name, previousID, "configuration_repo", config.Data, MofSHA256(config.Data)); err != nil {
				return 0, err
			}
			// A pre-enrolled node does not move to pending_apply when receiving
			// a configuration: it stays in pre-enrollment until its effective
			// registration (register.go). This covers the current
			// waiting_for_registration state and the legacy pending_enroll state
			// (written by older versions).
			if _, err := tx.Exec(`UPDATE agents SET state = 'pending_apply', config_apply_state = 'pending', config_apply_checked_at = ? WHERE agent_id IN (SELECT agent_id FROM agent_configurations WHERE configuration_name = ?) AND LOWER(COALESCE(state, '')) NOT IN ('waiting_for_registration','pending_enroll','pending_reregistration')`, NowValue(currentDBDriver()), name); err != nil {
				return 0, err
			}
			changed++
		}
		if agentID, ok := nodeAgentIDs[name]; ok {
			if _, err := tx.Exec(`INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`, agentID, name); err != nil {
				return 0, err
			}
			// Same: do not move a pre-enrolled node out of its state
			// (waiting_for_registration / legacy pending_enroll) when the
			// configuration is assigned to it.
			if _, err := tx.Exec(`UPDATE agents SET state = 'pending_apply', config_apply_state = 'pending', config_apply_checked_at = ? WHERE agent_id = ? AND LOWER(COALESCE(state, '')) NOT IN ('waiting_for_registration','pending_enroll','pending_reregistration')`, NowValue(currentDBDriver()), agentID); err != nil {
				return 0, err
			}
		}
	}
	if changed > 0 {
		// A compiled-configuration publish invalidates every persisted gate
		// decision (R10), so bump the global configuration revision atomically
		// with the content change. This lets the pull path reject a decision that
		// predates the publish at O(1) cost.
		if _, err := bumpConfigRevisionTx(tx); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return changed, nil
}
