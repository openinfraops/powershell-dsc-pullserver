package store

import (
	"database/sql"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
)

// RolloutStore is the injected data-access handle for progressive-rollout /
// deployment-gate operations (OPT6/F24). A handler receives the store and calls
// its methods instead of reaching for the process-wide db.Shared() pool, so a
// rollout handler holds no sql.DB handle and runs no SQL of its own.
type RolloutStore struct {
	db     *sql.DB
	driver string
}

// NewRolloutStore builds the store for a connection pool and driver. driver must
// be one of "sqlite", "mssql"/"sqlserver"; an empty value falls back to the
// configured driver (or to the sqlite-compatible path when no configuration is
// loaded, which is the case in unit tests whose schema is sqlite).
func NewRolloutStore(dbConn *sql.DB, driver string) *RolloutStore {
	if driver == "" && config.Current != nil {
		driver = config.Current.Database.Driver
	}
	return &RolloutStore{db: dbConn, driver: driver}
}

// DB exposes the underlying pool to request-aware helpers (identity resolution)
// that live in the handler packages. The returned handle is owned by the store
// and must never be closed by a handler.
func (s *RolloutStore) DB() *sql.DB { return s.db }

// RolloutEnabled reports the master group-deployment switch.
func (s *RolloutStore) RolloutEnabled() bool { return RolloutEnabled(s.db) }

// ListGroups returns all deployment groups (the rollout overview enumerates the
// rings and their gate/progress state).
func (s *RolloutStore) ListGroups() ([]schema.Group, error) { return ListGroups(s.db) }

// GroupDeploymentPaused reports whether the global deploy-by-group pause is on.
func (s *RolloutStore) GroupDeploymentPaused() bool { return GroupDeploymentPaused(s.db) }

// SetGroupDeploymentPaused sets or clears the global deploy-by-group pause.
func (s *RolloutStore) SetGroupDeploymentPaused(paused bool) error {
	return SetGroupDeploymentPaused(s.db, s.driver, paused)
}

// GetGroupGate returns a ring's current gate state.
func (s *RolloutStore) GetGroupGate(groupID int64) (GroupGate, error) {
	return GetGroupGate(s.db, groupID)
}

// GetRolloutPolicy returns a ring's rollout policy.
func (s *RolloutStore) GetRolloutPolicy(groupID int64) (RolloutPolicy, error) {
	return GetRolloutPolicy(s.db, groupID)
}

// SaveRolloutPolicy persists a ring's rollout policy.
func (s *RolloutStore) SaveRolloutPolicy(p RolloutPolicy) error {
	return SaveRolloutPolicy(s.db, s.driver, p)
}

// ComputeGroupProgress computes a ring's applied/validated/failed/missing counts.
func (s *RolloutStore) ComputeGroupProgress(groupID int64) (GroupProgress, error) {
	return ComputeGroupProgress(s.db, groupID)
}

// ListGroupDependencies lists a ring's upstream dependencies.
func (s *RolloutStore) ListGroupDependencies(groupID int64) ([]int64, error) {
	return ListGroupDependencies(s.db, groupID)
}

// ListGroupDependents lists the rings that depend on a ring.
func (s *RolloutStore) ListGroupDependents(groupID int64) ([]int64, error) {
	return ListGroupDependents(s.db, groupID)
}

// ListGroupGateEvents returns the append-only gate history for a ring.
func (s *RolloutStore) ListGroupGateEvents(groupID int64, limit int) ([]GateEvent, error) {
	return ListGroupGateEvents(s.db, groupID, limit)
}

// ForceGroupGateOpen opens a ring's gate for the current version (version scoped).
func (s *RolloutStore) ForceGroupGateOpen(groupID int64, actor, reason string) error {
	return ForceGroupGateOpen(s.db, s.driver, groupID, actor, reason)
}

// ApproveGroupGate approves a manual-promotion ring for the current version.
func (s *RolloutStore) ApproveGroupGate(groupID int64, actor, reason string) error {
	return ApproveGroupGate(s.db, s.driver, groupID, actor, reason)
}

// UndoApprovalGroupGate recalls a manual promotion approval for the current
// version, if no node has yet been served that version.
func (s *RolloutStore) UndoApprovalGroupGate(groupID int64, actor, reason string) error {
	return UndoApprovalGroupGate(s.db, s.driver, groupID, actor, reason)
}

// FreezeGroupGate freezes a ring's gate until an admin unfreezes it.
func (s *RolloutStore) FreezeGroupGate(groupID int64, actor, reason string) error {
	return FreezeGroupGate(s.db, s.driver, groupID, actor, reason)
}

// UnfreezeGroupGate clears a manual freeze, returning the ring to automatic gate
// evaluation.
func (s *RolloutStore) UnfreezeGroupGate(groupID int64, actor, reason string) error {
	return UnfreezeGroupGate(s.db, s.driver, groupID, actor, reason)
}

// AddGroupDependency adds an upstream dependency edge to a ring.
func (s *RolloutStore) AddGroupDependency(groupID, dependsOn int64) error {
	return AddGroupDependency(s.db, groupID, dependsOn)
}

// RemoveGroupDependency removes an upstream dependency edge.
func (s *RolloutStore) RemoveGroupDependency(groupID, dependsOn int64) error {
	return RemoveGroupDependency(s.db, groupID, dependsOn)
}
