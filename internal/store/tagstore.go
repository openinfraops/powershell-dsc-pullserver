package store

import (
	"database/sql"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
)

// TagStore is the injected data-access handle for node-tag and quarantine
// operations (OPT6/F24). A handler receives the store and calls its methods
// instead of reaching for the process-wide db.Shared() pool, so a tag handler
// holds no sql.DB handle and runs no SQL of its own. The shared effects of a tag
// write (membership/quarantine refresh, config staleness, quarantine release and
// recompile) are kept here so every tag writer goes through the same path.
type TagStore struct {
	db     *sql.DB
	driver string
}

// NewTagStore builds the store for a connection pool and driver. driver must be
// one of "sqlite", "mssql"/"sqlserver"; an empty value falls back to the
// configured driver (or to the sqlite-compatible path when no configuration is
// loaded, which is the case in unit tests whose schema is sqlite).
func NewTagStore(dbConn *sql.DB, driver string) *TagStore {
	if driver == "" && config.Current != nil {
		driver = config.Current.Database.Driver
	}
	return &TagStore{db: dbConn, driver: driver}
}

// DB exposes the underlying pool to request-aware helpers (identity resolution,
// group-move detection, overlap assertion) that live in the handler packages.
// The returned handle is owned by the store and must never be closed by a
// handler.
func (s *TagStore) DB() *sql.DB { return s.db }

// GetAgentTags returns the key/value tags of a node.
func (s *TagStore) GetAgentTags(agentID string) (map[string][]string, error) {
	return GetAgentTags(s.db, agentID)
}

// SetAgentTag sets (or appends) a value on a key tag of a node.
func (s *TagStore) SetAgentTag(agentID, key, value string) error {
	return SetAgentTag(s.db, s.driver, agentID, key, value)
}

// DeleteAgentTag removes a single value of a key tag of a node.
func (s *TagStore) DeleteAgentTag(agentID, key, value string) error {
	return DeleteAgentTag(s.db, agentID, key, value)
}

// DeleteAllAgentTags removes every tag of a node.
func (s *TagStore) DeleteAllAgentTags(agentID string) error {
	return DeleteAllAgentTags(s.db, agentID)
}

// DistinctTagKeys returns the distinct non-empty tag keys present on the nodes,
// to feed the tag filter/selector of the Nodes page.
func (s *TagStore) DistinctTagKeys() ([]string, error) {
	rows, err := s.db.Query(`SELECT DISTINCT tag_key FROM agent_tags WHERE tag_key IS NOT NULL AND tag_key <> '' ORDER BY tag_key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	keys := []string{}
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

// AgentQuarantineState reports whether a node is currently quarantined (no tag
// and the quarantine switch is on). Unlike the older IsAgentQuarantined helper,
// it returns a real database error so a caller on a tag-write / serving path can
// fail closed instead of silently treating an unresolved node as "not
// quarantined" (F9).
func (s *TagStore) AgentQuarantineState(agentID string) (bool, error) {
	return AgentQuarantineState(s.db, agentID)
}

// ResolveAgentGroup resolves the effective group (ring) of a node.
func (s *TagStore) ResolveAgentGroup(agentID string) (*schema.ResolvedGroup, error) {
	return ResolveAgentGroup(s.db, agentID)
}

// RefreshAgentMembershipCache recomputes a node's cached group/quarantine
// membership from its current tags and the rules.
func (s *TagStore) RefreshAgentMembershipCache(agentID string) error {
	return RefreshAgentMembershipCache(s.db, agentID)
}

// MarkAgentNeedsRecompile sets the needs_recompile flag on a node (the shared
// effect of every tag write).
func (s *TagStore) MarkAgentNeedsRecompile(agentID string) error {
	_, err := s.db.Exec(`UPDATE agents SET needs_recompile = 1 WHERE agent_id = ?`, agentID)
	return err
}

// NodeName returns the node_name of a node, reporting whether the row exists.
func (s *TagStore) NodeName(agentID string) (string, bool, error) {
	var name string
	found, err := QueryOptional(s.db.QueryRow(`SELECT COALESCE(node_name, '') FROM agents WHERE agent_id = ?`, agentID), &name)
	return name, found, err
}

// MatchingGroupsAfterTagAdd returns the groups (rings) that would match a node
// if the given tag key/value were added, so the caller can refuse an overlap
// (a node matching rules of two rings) unless the operation is confirmed.
func (s *TagStore) MatchingGroupsAfterTagAdd(agentID, key, value string) ([]schema.ResolvedGroup, error) {
	return MatchingGroupsAfterTagAdd(s.db, agentID, key, value)
}
