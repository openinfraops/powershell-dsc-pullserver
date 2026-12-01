package db

import (
	"database/sql"
)


// SetAgentTag adds a value to a key tag for an agent (multiple values allowed).
// Pass driverName as an argument to choose the SQL syntax.
func SetAgentTag(db *sql.DB, driverName, agentId, key, value string) error {
       var err error
       if driverName == "sqlite" {
	       _, err = db.Exec(`INSERT OR IGNORE INTO agent_tags (agent_id, tag_key, tag_value) VALUES (?, ?, ?)`, agentId, key, value)
       } else {
	       _, err = db.Exec(`IF NOT EXISTS (SELECT 1 FROM agent_tags WHERE agent_id = ? AND tag_key = ? AND tag_value = ?) INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES (?, ?, ?)`, agentId, key, value, agentId, key, value)
       }
       return err
}

// DeleteAgentTag deletes a specific value from a key tag for an agent.
func DeleteAgentTag(db *sql.DB, agentId, key, value string) error {
       _, err := db.Exec(`DELETE FROM agent_tags WHERE agent_id = ? AND tag_key = ? AND tag_value = ?`, agentId, key, value)
       return err
}

// DeleteAllAgentTags deletes all tags of an agent.
func DeleteAllAgentTags(db *sql.DB, agentId string) error {
	_, err := db.Exec(`DELETE FROM agent_tags WHERE agent_id = ?`, agentId)
	return err
}

// GetAgentTags returns all key/value tags for an agent (key -> array of values).
func GetAgentTags(db *sql.DB, agentId string) (map[string][]string, error) {
       rows, err := db.Query(`SELECT tag_key, tag_value FROM agent_tags WHERE agent_id = ?`, agentId)
       if err != nil {
	       return nil, err
       }
       defer rows.Close()
       tags := make(map[string][]string)
       for rows.Next() {
	       var k, v string
	       if err := rows.Scan(&k, &v); err == nil {
		       tags[k] = append(tags[k], v)
	       }
       }
       return tags, nil
}

// ListAgentsByTag returns the agent_ids having a given key/value tag.
func ListAgentsByTag(db *sql.DB, key, value string) ([]string, error) {
	rows, err := db.Query(`SELECT agent_id FROM agent_tags WHERE tag_key = ? AND tag_value = ?`, key, value)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err == nil {
			ids = append(ids, id)
		}
	}
	return ids, nil
}
