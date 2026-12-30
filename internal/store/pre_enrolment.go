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
// sql.ErrNoRows. The case of the name does not count, but the same case comes first.
//
// It returns ErrPreEnrolmentIgnored when an active node has this name: a pre-enrolment must
// not give its identity to another machine. The API refuses such a pre-enrolment, but an
// older version accepted it, and a node can be restored from the trash.
func FindPreEnrolment(database *sql.DB, nodeName string) (string, error) {
	// SQL Server ignores the case with its usual collation. SQLite already compares it.
	exact := ""
	if isMSSQL() {
		exact = " COLLATE Latin1_General_BIN2"
	}
	var id string
	err := database.QueryRow(`SELECT agent_id FROM agents
		WHERE LOWER(node_name) = LOWER(?) AND agent_id LIKE 'TEMP-%' AND deleted_at IS NULL
		ORDER BY CASE WHEN node_name`+exact+` = ? THEN 0 ELSE 1 END`, nodeName, nodeName).Scan(&id)
	if err != nil {
		return "", err
	}
	active, err := HasActiveNode(database, nodeName)
	if err != nil {
		return "", err
	}
	if active {
		return "", ErrPreEnrolmentIgnored
	}
	return id, nil
}
