package store

import (
	"database/sql"
	"fmt"
	"time"
)

// RevertConfigurationModel makes targetID the active version of the
// configuration base, in place of activeID.
//
// It is a publication like any other: the version swap, the state of the linked
// nodes and the config revision commit together, so a ring whose dependencies
// have not applied the version stays closed. Pre-enrolled nodes keep their state:
// they have nothing to re-apply.
func RevertConfigurationModel(database *sql.DB, driver, base string, activeID, targetID int64) error {
	return BumpConfigRevisionWith(database, true, func(tx *sql.Tx) error {
		versionName := base + "-" + time.Now().UTC().Format("20060102_150405.000")
		if _, err := tx.Exec(`UPDATE configuration_model SET name = ? WHERE id = ?`, versionName, activeID); err != nil {
			return fmt.Errorf("rename the active version: %w", err)
		}
		if _, err := tx.Exec(`UPDATE configuration_model SET name = ?, original_name = ?, previous_id = ? WHERE id = ?`, base, base, activeID, targetID); err != nil {
			return fmt.Errorf("promote the target version: %w", err)
		}
		if _, err := tx.Exec(`UPDATE agents SET needs_recompile = 1, state = 'pending_apply', config_apply_state = 'pending', config_apply_checked_at = ? WHERE agent_id IN (SELECT agent_id FROM agent_configurations WHERE configuration_name = ?) AND LOWER(COALESCE(state, '')) NOT IN ('waiting_for_registration','pending_enroll','pending_reregistration')`, NowValue(driver), base); err != nil {
			return fmt.Errorf("mark the linked nodes: %w", err)
		}
		return nil
	})
}
