package store

import (
	"database/sql"
	"sync"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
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

// setAgentEffectiveGroup writes the cached effective group id and the
// quarantine flag for an agent. A nil groupID clears the cached group (the node
// is an orphan or quarantined); quarantined records the R3 no-tag state, so the
// pull can decide whether to serve a configuration without re-evaluating rules.
func setAgentEffectiveGroup(database *sql.DB, agentID string, groupID *int64, quarantined bool) error {
	q := 0
	if quarantined {
		q = 1
	}
	var gid interface{}
	if groupID != nil {
		gid = *groupID
	}
	_, err := database.Exec(`UPDATE agents SET effective_group_id = ?, quarantined = ? WHERE agent_id = ?`, gid, q, agentID)
	return err
}

// SetAgentQuarantine marks an agent as quarantined (R3). Setting quarantined
// clears the cached effective group and sets the flag, so the pull no longer
// serves a configuration. It is used at registration for a freshly-enrolled node
// that carries no tag. The monitor refresh (refreshMembershipCache) recomputes
// membership — and clears the flag — once an admin adds a tag or forces the node
// into a ring.
func SetAgentQuarantine(database *sql.DB, agentID string, quarantined bool) error {
	if !quarantined {
		resolved, q, err := resolveAgentMembership(database, agentID)
		if err != nil {
			return err
		}
		var want *int64
		if resolved != nil {
			want = &resolved.ID
		}
		return setAgentEffectiveGroup(database, agentID, want, q)
	}
	return setAgentEffectiveGroup(database, agentID, nil, true)
}

// RefreshAgentMembershipCache recomputes the cached effective group and
// quarantine flag for an agent from the live membership rules, and writes them.
// It is called after a membership mutator (force/unforce, and now a tag
// set/delete) so the serving decision reflects the change immediately instead of
// waiting for the monitor refresh — e.g. forcing a quarantined node into a ring
// clears quarantine right away, and unforcing a tagless node re-quarantines it
// (R3). Using it on a tag change also means a tag add lifts quarantine (and a tag
// delete re-quarantines) without waiting for the rollout monitor, which stops
// when the global switch is off — R16.
func RefreshAgentMembershipCache(database *sql.DB, agentID string) error {
	resolved, q, err := resolveAgentMembership(database, agentID)
	if err != nil {
		return err
	}
	var want *int64
	if resolved != nil {
		want = &resolved.ID
	}
	return setAgentEffectiveGroup(database, agentID, want, q)
}

// RefreshMembershipCacheAll recomputes the cached effective group and quarantine
// flag for every active agent. It is used when the quarantine switch (F2) is
// turned on, so the tagless nodes are quarantined immediately instead of waiting
// for the monitor (which does not run when the rollout switch is off, and
// refreshes a bounded batch per tick).
func RefreshMembershipCacheAll(database *sql.DB) error {
	ids, err := activeAgentIDs(database)
	if err != nil {
		return err
	}
	for _, id := range ids {
		resolved, q, err := resolveAgentMembership(database, id)
		if err != nil {
			continue
		}
		var want *int64
		if resolved != nil {
			want = &resolved.ID
		}
		if err := setAgentEffectiveGroup(database, id, want, q); err != nil {
			return err
		}
	}
	return nil
}

// membershipCacheState returns the cached (effective_group_id, quarantined) pair
// for an agent. present=false means the agent row does not exist. A nil groupID
// means the node has no real ring (orphan or quarantine).
func membershipCacheState(database *sql.DB, agentID string) (*int64, bool, bool, error) {
	var id sql.NullInt64
	// quarantined is INTEGER on SQLite but BIT on SQL Server, so it must be
	// scanned into a driver-neutral type (sql.NullBool accepts both bool and
	// int64) rather than an int, which SQL Server rejects. Same pattern as
	// GetGroupRule.
	var q sql.NullBool
	err := database.QueryRow(`SELECT effective_group_id, quarantined FROM agents WHERE agent_id = ?`, agentID).Scan(&id, &q)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, false, false, nil
		}
		return nil, false, false, err
	}
	var idPtr *int64
	if id.Valid {
		v := id.Int64
		idPtr = &v
	}
	return idPtr, q.Bool, true, nil
}

// resolvedGroupFromID builds a ResolvedGroup from a cached group id, reading only
// the group's name/position (a single cheap query). It is the hot-path variant of
// ResolveAgentGroup used by the pull once the membership cache is populated.
func resolvedGroupFromID(database *sql.DB, groupID int64) *schema.ResolvedGroup {
	var r schema.ResolvedGroup
	r.ID = groupID
	found, err := QueryOptional(database.QueryRow(`SELECT COALESCE(name, ''), COALESCE(position, 0) FROM deployment_groups WHERE id = ?`, groupID), &r.Name, &r.Position)
	if err != nil {
		logs.Errorf("[MEMBERSHIP CACHE] resolve group %d name/position: %v", groupID, err)
		return &r // degraded: keep id, empty name/0 position
	}
	if !found {
		return &r // group no longer exists; absence is normal
	}
	return &r
}

// resolveAgentGroupCached returns the effective group of an agent from the cached
// effective_group_id and the quarantine flag, lazily resolving and caching on a
// miss. This is the hot-path resolution used by the pull: the first pull for a
// node resolves the live rules once (and writes the cache); every subsequent pull
// is a single column read. The second return value reports whether the node is
// quarantined (no tag, R3), which blocks serving any configuration.
func resolveAgentGroupCached(database *sql.DB, agentID string) (*schema.ResolvedGroup, bool, error) {
	gid, quarantined, present, err := membershipCacheState(database, agentID)
	if err != nil {
		return nil, false, err
	}
	if present {
		if quarantined {
			// F2 — the cached quarantine flag is only honoured while the switch is
			// on. When the switch is off, a stale flag does not quarantine the node:
			// fall through to the cached group (an Orphan when there is none).
			on, err := quarantineEnabled(database)
			if err != nil {
				return nil, false, err
			}
			if on {
				return nil, true, nil
			}
		}
		if gid != nil {
			return resolvedGroupFromID(database, *gid), false, nil
		}
		// Orphan (tagged, no group): served last.
		return nil, false, nil
	}
	resolved, q, err := resolveAgentMembership(database, agentID)
	if err != nil {
		return nil, false, err
	}
	var want *int64
	if resolved != nil {
		want = &resolved.ID
	}
	_ = setAgentEffectiveGroup(database, agentID, want, q)
	return resolved, q, nil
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
		resolved, q, err := resolveAgentMembership(database, agentID)
		if err != nil {
			continue
		}
		var want *int64
		if resolved != nil {
			want = &resolved.ID
		}
		curGid, curQ, present, err := membershipCacheState(database, agentID)
		if err != nil {
			continue
		}
		// Write only when the cached value actually changed, so a steady fleet
		// does not produce write amplification on every tick (R4).
		changed := !present
		if present {
			changed = (curGid == nil) != (want == nil)
			if curGid != nil && want != nil && *curGid != *want {
				changed = true
			}
			if curQ != q {
				changed = true
			}
		}
		if !changed {
			continue
		}
		if err := setAgentEffectiveGroup(database, agentID, want, q); err != nil {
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
