package store

import (
	"database/sql"
	"errors"
	"strings"
)

// IsPreEnrolment reports whether an agent_id is the one of a node that never registered.
func IsPreEnrolment(agentID string) bool { return strings.HasPrefix(agentID, "TEMP-") }

// HasActiveNode reports whether a node that registered, and is not in the trash, has this
// name, whatever the case.
func HasActiveNode(database *sql.DB, nodeName string) (bool, error) {
	var n int
	err := database.QueryRow(`SELECT COUNT(*) FROM agents
		WHERE LOWER(node_name) = LOWER(?) AND agent_id NOT LIKE 'TEMP-%' AND deleted_at IS NULL`, nodeName).Scan(&n)
	return n > 0, err
}

// ErrPreEnrolmentIgnored: a pre-enrolment has this name, but an active node has it too.
var ErrPreEnrolmentIgnored = errors.New("an active node has the name of this pre-enrolment")

// FindPreEnrolment returns the TEMP agent_id that waits for the node nodeName, or
// sql.ErrNoRows. The case of the name does not count, unless a live node has this name: all
// three must then be written the same way. An older version could leave, on SQLite, a
// pre-enrolment that differs by case from the node that registered.
func FindPreEnrolment(database *sql.DB, nodeName string) (string, error) {
	// SQL Server ignores the case with its usual collation: "written the same way" needs a
	// binary one. SQLite already compares the case.
	exact := ""
	if isMSSQL() {
		exact = " COLLATE Latin1_General_BIN2"
	}
	var id string
	err := database.QueryRow(`SELECT t.agent_id FROM agents t
		WHERE LOWER(t.node_name) = LOWER(?) AND t.agent_id LIKE 'TEMP-%' AND t.deleted_at IS NULL
		AND NOT EXISTS (SELECT 1 FROM agents h
			WHERE LOWER(h.node_name) = LOWER(t.node_name) AND h.agent_id NOT LIKE 'TEMP-%' AND h.deleted_at IS NULL
			AND (h.node_name`+exact+` <> t.node_name`+exact+` OR t.node_name`+exact+` <> ?))
		ORDER BY CASE WHEN t.node_name`+exact+` = ? THEN 0 ELSE 1 END`, nodeName, nodeName, nodeName).Scan(&id)
	return id, err
}
