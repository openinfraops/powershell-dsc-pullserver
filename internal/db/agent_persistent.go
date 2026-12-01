package db

import (
	"database/sql"
	"time"
)

// SetAgentPersistent marks or unmarks an agent as a persistent node subject to
// the re-registration policy (#87). A persistent node is a server whose
// identity must not be able to be taken over by an uncontrolled re-registration.
func SetAgentPersistent(database *sql.DB, driver, agentId string, persistent bool) error {
	val := 0
	if persistent {
		val = 1
	}
	_, err := database.Exec(`UPDATE agents SET persistent = ? WHERE agent_id = ?`, val, agentId)
	return err
}

// SetAgentState changes an agent's state. Used to set
// 'pending_reregistration' (approval mode of #87) then clear it after
// approval by an admin.
func SetAgentState(database *sql.DB, driver, agentId, state string) error {
	_, err := database.Exec(`UPDATE agents SET state = ? WHERE agent_id = ?`, state, agentId)
	return err
}

// OpenAgentReregistrationWindow opens a temporary re-registration window for a
// persistent node (#87, window mode). `until` is the time bound (UTC) before
// which a re-registration is accepted.
func OpenAgentReregistrationWindow(database *sql.DB, driver, agentId string, until time.Time) error {
	var val interface{}
	if driver == "mssql" || driver == "sqlserver" {
		val = until.UTC()
	} else {
		val = until.UTC().Format("2006-01-02 15:04:05")
	}
	_, err := database.Exec(`UPDATE agents SET reregistration_window_until = ? WHERE agent_id = ?`, val, agentId)
	return err
}

// CloseAgentReregistrationWindow closes (clears) the re-registration window of a
// persistent node. Used after manual approval or when the window must no longer
// allow re-registration.
func CloseAgentReregistrationWindow(database *sql.DB, driver, agentId string) error {
	_, err := database.Exec(`UPDATE agents SET reregistration_window_until = NULL WHERE agent_id = ?`, agentId)
	return err
}
