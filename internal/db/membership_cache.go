package db

import (
	"database/sql"
	"sync"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
)

// ---------------------------------------------------------------------------
// Cached membership (agents.effective_group_id)
// ---------------------------------------------------------------------------

// The pull path resolves a node's effective group (deployment ring) by reading the
// materialized agents.effective_group_id column instead of re-evaluating every
// membership rule and recompiling every name regex on each pull. This makes the
// group resolution a single column read (O(1)) rather than O(rules) + regex
// compilation, which is the dominant per-pull cost that R4 targets.
//
// The column is populated lazily on the first pull for a node (resolveAgentGroupCached)
// and refreshed periodically by the monitor (refreshMembershipCache), so it always
// tracks the live rules with a bounded staleness. It is NOT a permanent freeze:
// a rule/assignment/tag/name change is picked up within one refresh cycle.

// membershipMu guards the refresh cursor shared across monitor ticks.
var (
	membershipMu  sync.Mutex
	membershipCur int
)

// setAgentEffectiveGroup writes the cached effective group id for an agent.
// A nil groupID clears the cache (the node becomes an orphan).
func setAgentEffectiveGroup(database *sql.DB, agentID string, groupID *int64) error {
	if groupID == nil {
		_, err := database.Exec(`UPDATE agents SET effective_group_id = NULL WHERE agent_id = ?`, agentID)
		return err
	}
	_, err := database.Exec(`UPDATE agents SET effective_group_id = ? WHERE agent_id = ?`, *groupID, agentID)
	return err
}

// effectiveGroupID returns the cached effective group id for an agent and whether
// it is present. A missing agent row or a NULL column reports present=false.
func effectiveGroupID(database *sql.DB, agentID string) (int64, bool, error) {
	var id sql.NullInt64
	err := database.QueryRow(`SELECT effective_group_id FROM agents WHERE agent_id = ?`, agentID).Scan(&id)
	if err != nil {
		if err == sql.ErrNoRows {
			return 0, false, nil
		}
		return 0, false, err
	}
	if !id.Valid {
		return 0, false, nil
	}
	return id.Int64, true, nil
}

// resolvedGroupFromID builds a ResolvedGroup from a cached group id, reading only
// the group's name/position (a single cheap query). It is the hot-path variant of
// ResolveAgentGroup used by the pull once the membership cache is populated.
func resolvedGroupFromID(database *sql.DB, groupID int64) *schema.ResolvedGroup {
	var r schema.ResolvedGroup
	r.ID = groupID
	_ = database.QueryRow(`SELECT COALESCE(name, ''), COALESCE(position, 0) FROM deployment_groups WHERE id = ?`, groupID).
		Scan(&r.Name, &r.Position)
	return &r
}

// resolveAgentGroupCached returns the effective group of an agent from the cached
// effective_group_id, lazily resolving and caching on a miss. This is the hot-path
// resolution used by the pull: the first pull for a node resolves the live rules
// once (and writes the cache); every subsequent pull is a single column read.
func resolveAgentGroupCached(database *sql.DB, agentID string) (*schema.ResolvedGroup, error) {
	gid, ok, err := effectiveGroupID(database, agentID)
	if err != nil {
		return nil, err
	}
	if ok {
		return resolvedGroupFromID(database, gid), nil
	}
	resolved, err := ResolveAgentGroup(database, agentID)
	if err != nil {
		return nil, err
	}
	if resolved == nil {
		return nil, nil
	}
	_ = setAgentEffectiveGroup(database, agentID, &resolved.ID)
	return resolved, nil
}

// refreshMembershipCache recomputes the cached effective_group_id for a window of
// active agents, writing only the rows whose value actually changed (so a steady
// fleet does not produce write amplification on every tick). It bounds the work per
// tick with a round-robin cursor, so staleness stays within one full pass and the
// monitor never blocks on a large fleet. It is invoked by the rollout monitor.
func refreshMembershipCache(database *sql.DB, batch int) (int, error) {
	if batch <= 0 {
		batch = 1000
	}
	ids, err := activeAgentIDs(database)
	if err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, nil
	}
	membershipMu.Lock()
	start := membershipCur % len(ids)
	membershipMu.Unlock()

	processed := 0
	for i := 0; i < len(ids) && processed < batch; i++ {
		idx := (start + i) % len(ids)
		agentID := ids[idx]
		resolved, err := ResolveAgentGroup(database, agentID)
		if err != nil {
			continue
		}
		var want *int64
		if resolved != nil {
			want = &resolved.ID
		}
		cur, ok, err := effectiveGroupID(database, agentID)
		if err != nil {
			continue
		}
		changed := ok != (want != nil)
		if ok && want != nil && cur != *want {
			changed = true
		}
		if !changed {
			continue
		}
		if err := setAgentEffectiveGroup(database, agentID, want); err != nil {
			return processed, err
		}
		processed++
	}
	membershipMu.Lock()
	membershipCur = (start + batch) % len(ids)
	membershipMu.Unlock()
	return processed, nil
}

// activeAgentIDs returns the ids of non-deleted agents (the only nodes that can
// belong to a deployment ring).
func activeAgentIDs(database *sql.DB) ([]string, error) {
	rows, err := database.Query(`SELECT agent_id FROM agents WHERE deleted_at IS NULL`)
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
	return ids, rows.Err()
}

// membershipCacheReset clears the in-memory refresh cursor. It is used by tests.
func membershipCacheReset() {
	membershipMu.Lock()
	membershipCur = 0
	membershipMu.Unlock()
}
