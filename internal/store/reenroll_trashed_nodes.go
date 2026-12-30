package store

import "database/sql"

// ReenrollTrashedNodes tells whether a node in the trash that is pre-enrolled again may
// register again with the tags of its new pre-enrolment
// (dsc_settings.reenroll_trashed_nodes, off by default). An error must not be taken for
// "on".
func ReenrollTrashedNodes(database *sql.DB) (bool, error) {
	var on bool
	err := database.QueryRow(`SELECT reenroll_trashed_nodes FROM dsc_settings WHERE id = 1`).Scan(&on)
	if err == sql.ErrNoRows || (err != nil && (isMissingTable(err) || isMissingColumn(err))) {
		return false, nil
	}
	return on, err
}

// SetReenrollTrashedNodes writes the setting read by ReenrollTrashedNodes.
func SetReenrollTrashedNodes(database *sql.DB, on bool) error {
	_, err := database.Exec(`UPDATE dsc_settings SET reenroll_trashed_nodes = ? WHERE id = 1`, on)
	return err
}

// PurgeTrashedAgentTx deletes a node that is in the trash, with everything attached to it. It
// returns false, and deletes nothing, when the node is not in the trash.
func PurgeTrashedAgentTx(tx *sql.Tx, agentID string) (bool, error) {
	var inTrash int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = ? AND deleted_at IS NOT NULL`, agentID).Scan(&inTrash); err != nil || inTrash == 0 {
		return false, err
	}
	return true, purgeAgentTx(tx, agentID)
}
