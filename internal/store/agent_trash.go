package store

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// SoftDeleteAgent moves the agent to the trash: the row is kept but
// marked deleted_at/deleted_by. The configuration is no longer served and the
// node disappears from the active lists.
func SoftDeleteAgent(database *sql.DB, driver, agentId, deletedBy string) error {
	_, err := database.Exec(`UPDATE agents SET deleted_at = ?, deleted_by = ? WHERE agent_id = ?`, NowValue(driver), deletedBy, agentId)
	return err
}

// RestoreAgent removes an agent from the trash by clearing deleted_at/deleted_by.
func RestoreAgent(database *sql.DB, driver, agentId string) error {
	_, err := database.Exec(`UPDATE agents SET deleted_at = NULL, deleted_by = NULL WHERE agent_id = ?`, agentId)
	return err
}

// PurgeDeletedAgents permanently deletes agents in the trash for more than
// retentionDays days, together with their dependencies (tags, reports,
// configurations, IPs, properties and error occurrences). Returns the number of
// purged agents.
func PurgeDeletedAgents(database *sql.DB, driver string, retentionDays int) (int64, error) {
	if retentionDays <= 0 {
		return 0, fmt.Errorf("retentionDays must be > 0")
	}

	driver = strings.ToLower(driver)
	var ids []string
	var err error

	if IsMSSQL(driver) {
		ids, err = collectDeletedAgentIDs(database, `SELECT agent_id FROM agents WHERE deleted_at IS NOT NULL AND deleted_at < DATEADD(day, -?, ?)`, retentionDays, time.Now().UTC())
	} else {
		modifier := fmt.Sprintf("-%d days", retentionDays)
		// The dates written up to 2.0.0-rc5 end with a zone name that datetime() does
		// not read. They are UTC, and their first 19 characters are enough.
		ids, err = collectDeletedAgentIDs(database, `SELECT agent_id FROM agents WHERE deleted_at IS NOT NULL AND datetime(substr(deleted_at, 1, 19)) < datetime('now', ?)`, modifier)
	}
	if err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, nil
	}

	tx, err := database.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	var purged int64
	for _, id := range ids {
		if err := purgeAgentTx(tx, id); err != nil {
			return purged, err
		}
		purged++
	}

	if err := tx.Commit(); err != nil {
		return purged, err
	}
	return purged, nil
}

// purgeAgentTx deletes a single agent row and all its dependencies within the
// given transaction. error_occurrences is deleted here (not only via
// PurgeEphemeralErrorOccurrences) so a manual or scheduled purge cannot leave
// orphaned occurrence metadata readable through the error-group node endpoints.
func purgeAgentTx(tx *sql.Tx, id string) error {
	for _, q := range []string{
		`DELETE FROM agent_tags WHERE agent_id = ?`,
		`DELETE FROM reports WHERE agent_id = ?`,
		`DELETE FROM agent_configurations WHERE agent_id = ?`,
		`DELETE FROM agent_ips WHERE agent_id = ?`,
		`DELETE FROM node_properties WHERE node_id = ?`,
		`DELETE FROM error_occurrences WHERE node_id = ?`,
		`DELETE FROM ring_deployment_members WHERE agent_id = ?`,
		`DELETE FROM agent_group_assignments WHERE agent_id = ?`,
		`DELETE FROM drift_events WHERE agent_id = ?`,
		`DELETE FROM drift_state WHERE agent_id = ?`,
		`DELETE FROM pending_reregistrations WHERE agent_id = ?`,
	} {
		if _, err := tx.Exec(q, id); err != nil {
			return err
		}
	}
	_, err := tx.Exec(`DELETE FROM agents WHERE agent_id = ?`, id)
	return err
}

// PurgeAgent permanently deletes a single agent that is already in the trash,
// together with its dependencies, regardless of the configured retention period
// (force purge). It refuses to delete an active (non-trashed) node, which must
// first be moved to the trash with SoftDeleteAgent. Returns whether the agent
// was actually purged.
func PurgeAgent(database *sql.DB, driver, agentId string) (bool, error) {
	driver = strings.ToLower(driver)
	var inTrash int
	if err := database.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = ? AND deleted_at IS NOT NULL`, agentId).Scan(&inTrash); err != nil {
		return false, err
	}
	if inTrash == 0 {
		return false, nil
	}
	tx, err := database.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if err := purgeAgentTx(tx, agentId); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// TrashInactiveEphemeralNodes soft-deletes the ephemeral nodes
// (agents.persistent = 0) that have not communicated for inactiveDays days.
// The inactivity anchor is agents.last_communication (falling back to
// registered_at if absent). The permanent purge remains the responsibility of
// PurgeDeletedAgents (agent purge task). Returns the number of trashed nodes.
func TrashInactiveEphemeralNodes(database *sql.DB, driver string, inactiveDays int) (int64, error) {
	if inactiveDays <= 0 {
		return 0, fmt.Errorf("inactiveDays must be > 0")
	}
	driver = strings.ToLower(driver)
	var ids []string
	var err error

	if IsMSSQL(driver) {
		ids, err = collectDeletedAgentIDs(database, `SELECT agent_id FROM agents WHERE persistent = 0 AND deleted_at IS NULL AND agent_id NOT LIKE 'TEMP-%' AND LOWER(COALESCE(state, '')) != 'waiting_for_registration' AND COALESCE(last_communication, registered_at) < DATEADD(day, -?, ?)`, inactiveDays, time.Now().UTC())
	} else {
		modifier := fmt.Sprintf("-%d days", inactiveDays)
		ids, err = collectDeletedAgentIDs(database, `SELECT agent_id FROM agents WHERE persistent = 0 AND deleted_at IS NULL AND agent_id NOT LIKE 'TEMP-%' AND LOWER(COALESCE(state, '')) != 'waiting_for_registration' AND datetime(COALESCE(last_communication, registered_at)) < datetime('now', ?)`, modifier)
	}
	if err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, nil
	}

	now := NowValue(driver)
	var trashed int64
	for _, id := range ids {
		res, err := database.Exec(`UPDATE agents SET deleted_at = ?, deleted_by = ? WHERE agent_id = ? AND deleted_at IS NULL`, now, "cleanup", id)
		if err != nil {
			return trashed, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			trashed++
		}
	}
	return trashed, nil
}

func collectDeletedAgentIDs(database *sql.DB, query string, args ...interface{}) ([]string, error) {
	rows, err := database.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err == nil && id != "" {
			ids = append(ids, id)
		}
	}
	return ids, rows.Err()
}
