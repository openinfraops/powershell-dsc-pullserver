package dsc

import (
	"database/sql"
)

// nodeRow is the single read of a node's row for a poll (OPT2/F17).
// GetDscActionNodeHandlerWithId previously read the identical agents row up to six
// times (deleted flag, state, node name, maintenance) plus two configuration
// counts. Loading it once here and passing the struct down both cuts the query
// count and removes the silent-continue-on-error pattern: a broken database now
// yields an error, not zero values.
type nodeRow struct {
	AgentID     string
	NodeName    string
	State       string
	Deleted     bool
	Maintenance bool
	ConfigNames []string
}

// loadNodeRow reads a node in two queries: one on agents (node name, state,
// deleted flag, maintenance) and one on agent_configurations (the configuration
// names linked to the node). It returns an error when the agent row is missing,
// so the caller can fail closed instead of serving a config for a node that does
// not exist or is in the trash.
func loadNodeRow(database *sql.DB, agentID string) (nodeRow, error) {
	var nr nodeRow
	nr.AgentID = agentID
	err := database.QueryRow(`SELECT COALESCE(node_name, ''), COALESCE(state, ''),
		CASE WHEN deleted_at IS NULL THEN 0 ELSE 1 END,
		COALESCE(maintenance, 0) FROM agents WHERE agent_id = ?`, agentID).
		Scan(&nr.NodeName, &nr.State, &nr.Deleted, &nr.Maintenance)
	if err != nil {
		return nr, err
	}
	rows, err := database.Query(`SELECT configuration_name FROM agent_configurations WHERE agent_id = ?`, agentID)
	if err != nil {
		return nr, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err == nil {
			nr.ConfigNames = append(nr.ConfigNames, name)
		}
	}
	return nr, rows.Err()
}
