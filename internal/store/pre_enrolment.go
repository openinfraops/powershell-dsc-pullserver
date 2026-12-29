package store

import "database/sql"

// FindPreEnrolment returns the TEMP agent_id that waits for the node nodeName, or
// sql.ErrNoRows. The case of the name does not count, unless a live node has this name: all
// three must then be written the same way. An older version could leave, on SQLite, a
// pre-enrolment that differs by case from the node that registered.
func FindPreEnrolment(database *sql.DB, nodeName string) (string, error) {
	var id string
	err := database.QueryRow(`SELECT t.agent_id FROM agents t
		WHERE LOWER(t.node_name) = LOWER(?) AND t.agent_id LIKE 'TEMP-%' AND t.deleted_at IS NULL
		AND NOT EXISTS (SELECT 1 FROM agents h
			WHERE LOWER(h.node_name) = LOWER(t.node_name) AND h.agent_id NOT LIKE 'TEMP-%' AND h.deleted_at IS NULL
			AND (h.node_name <> t.node_name OR t.node_name <> ?))
		ORDER BY CASE WHEN t.node_name = ? THEN 0 ELSE 1 END`, nodeName, nodeName, nodeName).Scan(&id)
	return id, err
}
