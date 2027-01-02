package store

import (
	"database/sql"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
)

// GroupStore is the injected data-access handle for deployment-group (ring) and
// membership-rule operations (OPT6/F24). A handler receives the store and calls
// its methods instead of reaching for the process-wide db.Shared() pool, so a
// group handler holds no sql.DB handle and runs no SQL of its own.
type GroupStore struct {
	db     *sql.DB
	driver string
}

// NewGroupStore builds the store for a connection pool and driver. driver must be
// one of "sqlite", "mssql"/"sqlserver"; an empty value falls back to the
// configured driver (or to the sqlite-compatible path when no configuration is
// loaded, which is the case in unit tests whose schema is sqlite).
func NewGroupStore(dbConn *sql.DB, driver string) *GroupStore {
	if driver == "" && config.Current != nil {
		driver = config.Current.Database.Driver
	}
	return &GroupStore{db: dbConn, driver: driver}
}

// DB exposes the underlying pool to request-aware helpers (identity resolution,
// group-move detection) that live in the handler packages. The returned handle is
// owned by the store and must never be closed by a handler.
func (s *GroupStore) DB() *sql.DB { return s.db }

// ListGroups returns all deployment groups with rule/member counts.
func (s *GroupStore) ListGroups() ([]schema.Group, error) { return ListGroups(s.db) }

// ListOverlapNodes returns the nodes whose tags match the rules of more than one
// ring (SEC2/F31).
func (s *GroupStore) ListOverlapNodes() ([]schema.GroupOverlap, error) {
	return ListOverlapNodes(s.db)
}

// GetGroup returns a single group, or nil when it does not exist.
func (s *GroupStore) GetGroup(id int64) (*schema.Group, error) { return GetGroup(s.db, id) }

// CountGroupRules returns the number of membership rules of a group.
func (s *GroupStore) CountGroupRules(groupID int64) (int, error) {
	return CountGroupRules(s.db, groupID)
}

// CountGroupMembers returns the number of members (forced + auto) of a group.
func (s *GroupStore) CountGroupMembers(groupID int64) (int, error) {
	return CountGroupMembers(s.db, groupID)
}

// ListGroupMembers lists the members (forced + auto, deduplicated) of a group.
func (s *GroupStore) ListGroupMembers(groupID int64) ([]schema.GroupAssignment, error) {
	return ListGroupMembers(s.db, groupID)
}

// CreateGroup creates a deployment group and returns its id.
func (s *GroupStore) CreateGroup(name, description string, position int) (int64, error) {
	return CreateGroup(s.db, name, description, position)
}

// UpdateGroup updates a deployment group.
func (s *GroupStore) UpdateGroup(id int64, name, description string, position int) error {
	return UpdateGroup(s.db, id, name, description, position)
}

// DeleteGroup deletes a group and its rules/assignments.
func (s *GroupStore) DeleteGroup(id int64) error { return DeleteGroup(s.db, id) }

// OrphanedGroup returns the built-in virtual "Orphaned" group (id=0).
func (s *GroupStore) OrphanedGroup() (schema.Group, error) { return OrphanedGroup(s.db) }

// ListOrphanedAgents lists the nodes whose effective group is nil.
func (s *GroupStore) ListOrphanedAgents() ([]schema.GroupAssignment, error) {
	return ListOrphanedAgents(s.db)
}

// ListGroupRules lists the membership rules of a group.
func (s *GroupStore) ListGroupRules(groupID int64) ([]schema.GroupRule, error) {
	return ListGroupRules(s.db, groupID)
}

// CreateGroupRule creates a membership rule and returns its id.
func (s *GroupStore) CreateGroupRule(groupID int64, matchOn, namePattern, tagKey, tagValue string, priority int, enabled bool) (int64, error) {
	return CreateGroupRule(s.db, groupID, matchOn, namePattern, tagKey, tagValue, priority, enabled)
}

// UpdateGroupRule updates a membership rule.
func (s *GroupStore) UpdateGroupRule(ruleID, groupID int64, matchOn, namePattern, tagKey, tagValue string, priority int, enabled bool) error {
	return UpdateGroupRule(s.db, ruleID, groupID, matchOn, namePattern, tagKey, tagValue, priority, enabled)
}

// DeleteGroupRule deletes a membership rule.
func (s *GroupStore) DeleteGroupRule(ruleID int64) error { return DeleteGroupRule(s.db, ruleID) }

// GetGroupRule returns a single membership rule, or nil when it does not exist.
func (s *GroupStore) GetGroupRule(ruleID int64) (*schema.GroupRule, error) {
	return GetGroupRule(s.db, ruleID)
}

// CountAgentsMatchingGroupRule returns the number of nodes that currently match a
// membership rule (used to warn when a ring will stay empty).
func (s *GroupStore) CountAgentsMatchingGroupRule(matchOn, namePattern, tagKey, tagValue string) (int, error) {
	return CountAgentsMatchingGroupRule(s.db, matchOn, namePattern, tagKey, tagValue)
}

// ResolveAgentGroup resolves the effective group (ring) of a node.
func (s *GroupStore) ResolveAgentGroup(agentID string) (*schema.ResolvedGroup, error) {
	return ResolveAgentGroup(s.db, agentID)
}

// GetAgentGroupAssignment returns the forced group assignment of a node, or nil.
func (s *GroupStore) GetAgentGroupAssignment(agentID string) (*schema.GroupAssignment, error) {
	return GetAgentGroupAssignment(s.db, agentID)
}

// SetAgentGroup forces a node into a group.
func (s *GroupStore) SetAgentGroup(agentID string, groupID int64, reason, actor string) error {
	return SetAgentGroup(s.db, agentID, groupID, reason, actor)
}

// ClearAgentGroup clears the forced group of a node.
func (s *GroupStore) ClearAgentGroup(agentID string) error { return ClearAgentGroup(s.db, agentID) }

// MarkAgentNeedsRecompile sets the needs_recompile flag on a node (the shared
// effect of a group sync).
func (s *GroupStore) MarkAgentNeedsRecompile(agentID string) error {
	_, err := s.db.Exec(`UPDATE agents SET needs_recompile = 1 WHERE agent_id = ?`, agentID)
	return err
}
