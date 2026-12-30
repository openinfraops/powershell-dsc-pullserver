package store

import (
	"database/sql"
	"strings"
)

// normalizeTagKey lower-cases and trims a tag key so the same key is stored and
// looked up uniformly. SEC2/F31: `tagsMatchRule` compared the rule value
// case-insensitively but looked the key up in a map, which is case-sensitive, so
// `Env` and `env` were treated as two different keys. Lower-casing at the write
// and read boundary makes them one key everywhere (rings ship for the first time
// in 2.0.0, so there is no installed base to migrate).
func normalizeTagKey(key string) string {
	return strings.ToLower(strings.TrimSpace(key))
}

// SetAgentTag adds a value to a key tag for an agent (multiple values allowed).
// The key is lower-cased (see normalizeTagKey, SEC2/F31). Pass driverName as an
// argument to choose the SQL syntax.
func SetAgentTag(db *sql.DB, driverName, agentId, key, value string) error {
	key = normalizeTagKey(key)
	var err error
	if driverName == "sqlite" {
		_, err = db.Exec(`INSERT OR IGNORE INTO agent_tags (agent_id, tag_key, tag_value) VALUES (?, ?, ?)`, agentId, key, value)
	} else {
		_, err = db.Exec(`IF NOT EXISTS (SELECT 1 FROM agent_tags WHERE agent_id = ? AND tag_key = ? AND tag_value = ?) INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES (?, ?, ?)`, agentId, key, value, agentId, key, value)
	}
	return err
}

// DeleteAgentTag deletes a specific value from a key tag for an agent. The key is
// lower-cased (see normalizeTagKey, SEC2/F31).
func DeleteAgentTag(db *sql.DB, agentId, key, value string) error {
	_, err := db.Exec(`DELETE FROM agent_tags WHERE agent_id = ? AND tag_key = ? AND tag_value = ?`, agentId, normalizeTagKey(key), value)
	return err
}

// DeleteAllAgentTags deletes all tags of an agent.
func DeleteAllAgentTags(db *sql.DB, agentId string) error {
	_, err := db.Exec(`DELETE FROM agent_tags WHERE agent_id = ?`, agentId)
	return err
}

// GetAgentTags returns all key/value tags for an agent (key -> array of values).
// Keys are lower-cased so `Env` and `env` read as one key (SEC2/F31).
func GetAgentTags(db *sql.DB, agentId string) (map[string][]string, error) {
	rows, err := db.Query(`SELECT tag_key, tag_value FROM agent_tags WHERE agent_id = ?`, agentId)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	tags := make(map[string][]string)
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		k = normalizeTagKey(k)
		tags[k] = append(tags[k], v)
	}
	return tags, rows.Err()
}

// ListAgentsByTag returns the agent_ids having a given key/value tag. The key is
// lower-cased (see normalizeTagKey, SEC2/F31).
func ListAgentsByTag(db *sql.DB, key, value string) ([]string, error) {
	rows, err := db.Query(`SELECT agent_id FROM agent_tags WHERE tag_key = ? AND tag_value = ?`, normalizeTagKey(key), value)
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
