package db

import (
	"database/sql"
	"time"
)

// SetAgentMaintenance enters or exits maintenance for a node.
//
// While a node is in maintenance it keeps its currently applied configuration
// but is never assigned a new/updated one (GetDscAction answers OK). Setting
// maintenance records the reason and the timestamp it was entered; exiting
// clears both. The audit entry is written by the caller (handler) so it can
// carry the before/after state and the acting user.
func SetAgentMaintenance(database *sql.DB, driver, agentId string, enabled bool, reason string) error {
	val := boolInt(enabled)
	var reasonVal interface{} = nullIfEmpty(reason)
	var sinceVal interface{}
	if enabled {
		if driver == "mssql" || driver == "sqlserver" {
			sinceVal = time.Now().UTC()
		} else {
			sinceVal = time.Now().UTC().Format("2006-01-02 15:04:05")
		}
	}
	_, err := database.Exec(`UPDATE agents SET maintenance = ?, maintenance_reason = ?, maintenance_since = ? WHERE agent_id = ?`,
		val, reasonVal, sinceVal, agentId)
	return err
}
