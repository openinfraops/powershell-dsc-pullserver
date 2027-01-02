package store

import (
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
)

// ---------------------------------------------------------------------------
// Groups (deployment rings)
// ---------------------------------------------------------------------------

// OrphanedGroupName is the name of the built-in, virtual "Orphaned" group
// (id=0): it holds every node whose effective group is nil (no forced
// assignment and no enabled matching rule, but carrying at least one tag). It
// is served last, after every real gated ring. It is not stored in the
// database and cannot be deleted or edited.
const OrphanedGroupName = "Orphaned"

// QuarantineGroupName is the name of the built-in, virtual "Quarantine" group
// (id=-1): it holds every node with NO tag (R3). A quarantined node is NOT
// served any configuration (the pull answers OK with no MOF), unlike Orphaned
// which is served last. Only a tag/both rule or an administrative force (with a
// justification) moves a node out of quarantine. It is not stored in the
// database and cannot be deleted or edited.
const QuarantineGroupName = "Quarantine"

// QuarantineGroupID is the virtual id of the Quarantine group (negative so it
// can never collide with a real deployment_groups.id).
const QuarantineGroupID int64 = -1

// CreateGroup inserts a group and returns its id.
func CreateGroup(database *sql.DB, name, description string, position int) (int64, error) {
	return InsertReturningID(database,
		`INSERT INTO deployment_groups (name, description, position) VALUES (?, ?, ?)`,
		name, description, position)
}

// UpdateGroup updates a group's name, description and position.
func UpdateGroup(database *sql.DB, id int64, name, description string, position int) error {
	_, err := database.Exec(`UPDATE deployment_groups SET name = ?, description = ?, position = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, name, description, position, id)
	return err
}

// ErrGroupHasDependents is returned by DeleteGroup when another ring depends on
// the group: deleting it would remove a condition of that ring's gate.
var ErrGroupHasDependents = errors.New("another ring depends on this group")

// DeleteGroup removes a group and everything attached to it in one transaction:
// rules, forced assignments, policy, dependencies, gate, gate history and pinned
// members. It bumps the config revision, because the members change ring.
func DeleteGroup(database *sql.DB, id int64) error {
	var members []string
	err := BumpConfigRevisionWith(database, true, func(tx *sql.Tx) error {
		var dependents int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM group_dependencies WHERE depends_on_group_id = ?`, id).Scan(&dependents); err != nil {
			return err
		}
		if dependents > 0 {
			return ErrGroupHasDependents
		}
		var err error
		if members, err = cachedMembersTx(tx, id); err != nil {
			return err
		}
		for _, q := range []string{
			`UPDATE agents SET effective_group_id = NULL WHERE effective_group_id = ?`,
			`DELETE FROM ring_deployment_members WHERE group_id = ?`,
			`DELETE FROM group_gate_events WHERE group_id = ?`,
			`DELETE FROM group_gate WHERE group_id = ?`,
			`DELETE FROM group_rollout_policy WHERE group_id = ?`,
			`DELETE FROM group_dependencies WHERE group_id = ?`,
			`DELETE FROM agent_group_assignments WHERE group_id = ?`,
			`DELETE FROM group_rules WHERE group_id = ?`,
			`DELETE FROM deployment_groups WHERE id = ?`,
		} {
			if _, err := tx.Exec(q, id); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	// The group is gone: a failure here is repaired by the monitor's refresh.
	for _, agentID := range members {
		if err := RefreshAgentMembershipCache(database, agentID); err != nil {
			logs.Warnf("[GROUPS] refresh membership of agent %s after deleting group %d: %v", agentID, id, err)
		}
	}
	return nil
}

// cachedMembersTx returns the agents whose cached ring is the given group.
func cachedMembersTx(tx *sql.Tx, groupID int64) ([]string, error) {
	rows, err := tx.Query(`SELECT agent_id FROM agents WHERE effective_group_id = ?`, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// GetGroup returns a single group, or nil when it does not exist.
func GetGroup(database *sql.DB, id int64) (*schema.Group, error) {
	var g schema.Group
	err := database.QueryRow(`SELECT id, name, COALESCE(description, ''), COALESCE(position, 0) FROM deployment_groups WHERE id = ?`, id).
		Scan(&g.ID, &g.Name, &g.Description, &g.Position)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &g, nil
}

// GetGroupByName returns a single group by name, or nil when it does not exist.
func GetGroupByName(database *sql.DB, name string) (*schema.Group, error) {
	var g schema.Group
	err := database.QueryRow(`SELECT id, name, COALESCE(description, ''), COALESCE(position, 0) FROM deployment_groups WHERE name = ?`, name).
		Scan(&g.ID, &g.Name, &g.Description, &g.Position)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &g, nil
}

// ListGroups returns all groups, ordered by position then name. MemberCount is
// computed by resolving every rule/forced assignment (a node is counted once).
func ListGroups(database *sql.DB) ([]schema.Group, error) {
	return listGroupsWithTickCache(database, nil)
}

// listGroupsWithTickCache lets the rollout monitor reuse the membership it
// already resolved once per tick instead of calling CountGroupMembers and the
// virtual-group counts (each O(agents × groups)) for every ring.
func listGroupsWithTickCache(database *sql.DB, cache *rolloutTickCache) ([]schema.Group, error) {
	countOf := func(groupID int64) int {
		mc, _ := CountGroupMembers(database, groupID)
		return mc
	}
	if cache != nil {
		countOf = cache.countOf
	}
	rows, err := database.Query(`SELECT id, name, COALESCE(description, ''), COALESCE(position, 0) FROM deployment_groups ORDER BY position, name`)
	if err != nil {
		return nil, err
	}

	var groups []schema.Group
	for rows.Next() {
		var g schema.Group
		if err := rows.Scan(&g.ID, &g.Name, &g.Description, &g.Position); err != nil {
			rows.Close()
			return nil, err
		}
		groups = append(groups, g)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()

	// Count rules/members after the result set is closed, so the counts can run
	// their own queries even on a single-connection pool.
	for i := range groups {
		if rc, err := CountGroupRules(database, groups[i].ID); err == nil {
			groups[i].RuleCount = rc
		}
		groups[i].MemberCount = countOf(groups[i].ID)
	}

	// Append the built-in, non-deletable "Orphaned" group (tagged, no effective
	// group, served last) and the "Quarantine" group (no tag, not served). Both
	// sort last (id=0 and id=-1, virtual).
	if cache != nil {
		groups = append(groups, cache.orphanedGroup(), cache.quarantineGroup())
	} else {
		if og, err := OrphanedGroup(database); err == nil {
			groups = append(groups, og)
		}
		if qg, err := QuarantineGroup(database); err == nil {
			groups = append(groups, qg)
		}
	}
	return groups, nil
}

// CountGroupRules returns the number of membership rules for a group.
func CountGroupRules(database *sql.DB, groupID int64) (int, error) {
	var n int
	err := database.QueryRow(`SELECT COUNT(*) FROM group_rules WHERE group_id = ?`, groupID).Scan(&n)
	return n, err
}

// CountGroupMembers returns the number of nodes currently resolved into a
// group. It counts nodes pinned by a forced assignment to the group, plus the
// auto nodes whose effective (globally-resolved) group is this one.
func CountGroupMembers(database *sql.DB, groupID int64) (int, error) {
	var forced int
	if err := database.QueryRow(`SELECT COUNT(*) FROM agent_group_assignments WHERE group_id = ?`, groupID).Scan(&forced); err != nil {
		return 0, err
	}

	ids, err := ListAgentIDs(database)
	if err != nil {
		return 0, err
	}
	count := forced
	for _, id := range ids {
		// A node pinned to a group is counted as a forced member of that group
		// only, never as an auto member here.
		if ass, err := GetAgentGroupAssignment(database, id); err != nil {
			return 0, err
		} else if ass != nil {
			continue
		}
		auto, err := resolveAutoGroupID(database, id)
		if err != nil {
			return 0, err
		}
		if auto == groupID {
			count++
		}
	}
	return count, nil
}

// ---------------------------------------------------------------------------
// Group rules
// ---------------------------------------------------------------------------

// validateRuleMatchOn enforces the R3 membership-rule rules at the DB layer: a
// bare "name" match_on is rejected (the node declares its own name), and a
// "tag"/"both" rule must carry a tag key.
func validateRuleMatchOn(matchOn, tagKey string) error {
	switch matchOn {
	case "tag", "both":
		if strings.TrimSpace(tagKey) == "" {
			return fmt.Errorf("match_on=%s requires a non-empty tag_key", matchOn)
		}
		return nil
	default:
		return fmt.Errorf("invalid match_on %q: only 'tag' or 'both' are allowed (a rule based on the node name only is not allowed)", matchOn)
	}
}

// CreateGroupRule inserts a membership rule and returns its id.
func CreateGroupRule(database *sql.DB, groupID int64, matchOn, namePattern, tagKey, tagValue string, priority int, enabled bool) (int64, error) {
	if err := validateRuleMatchOn(matchOn, tagKey); err != nil {
		return 0, err
	}
	return InsertReturningID(database,
		`INSERT INTO group_rules (group_id, match_on, name_pattern, tag_key, tag_value, priority, enabled) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		groupID, matchOn, namePattern, tagKey, tagValue, priority, enabled)
}

// UpdateGroupRule updates a membership rule.
func UpdateGroupRule(database *sql.DB, ruleID, groupID int64, matchOn, namePattern, tagKey, tagValue string, priority int, enabled bool) error {
	if err := validateRuleMatchOn(matchOn, tagKey); err != nil {
		return err
	}
	_, err := database.Exec(`UPDATE group_rules SET group_id = ?, match_on = ?, name_pattern = ?, tag_key = ?, tag_value = ?, priority = ?, enabled = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
		groupID, matchOn, namePattern, tagKey, tagValue, priority, enabled, ruleID)
	return err
}

// DeleteGroupRule removes a membership rule.
func DeleteGroupRule(database *sql.DB, ruleID int64) error {
	_, err := database.Exec(`DELETE FROM group_rules WHERE id = ?`, ruleID)
	return err
}

// GetGroupRule returns a single rule, or nil when it does not exist.
func GetGroupRule(database *sql.DB, ruleID int64) (*schema.GroupRule, error) {
	var r schema.GroupRule
	// enabled is INTEGER on SQLite but BIT on SQL Server, so it must be scanned
	// into a driver-neutral type (sql.NullBool accepts both bool and int64) rather
	// than an int, which SQL Server rejects.
	var enabled sql.NullBool
	err := database.QueryRow(`SELECT id, group_id, match_on, COALESCE(name_pattern, ''), COALESCE(tag_key, ''), COALESCE(tag_value, ''), COALESCE(priority, 0), enabled FROM group_rules WHERE id = ?`, ruleID).
		Scan(&r.ID, &r.GroupID, &r.MatchOn, &r.NamePattern, &r.TagKey, &r.TagValue, &r.Priority, &enabled)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.Enabled = enabled.Bool
	return &r, nil
}

// ListGroupRules returns all rules of a group ordered by priority then id.
func ListGroupRules(database *sql.DB, groupID int64) ([]schema.GroupRule, error) {
	rows, err := database.Query(`SELECT id, group_id, match_on, COALESCE(name_pattern, ''), COALESCE(tag_key, ''), COALESCE(tag_value, ''), COALESCE(priority, 0), enabled FROM group_rules WHERE group_id = ? ORDER BY priority, id`, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var rules []schema.GroupRule
	for rows.Next() {
		var r schema.GroupRule
		// enabled is INTEGER on SQLite but BIT on SQL Server, so scan into a
		// driver-neutral type (see GetGroupRule).
		var enabled sql.NullBool
		if err := rows.Scan(&r.ID, &r.GroupID, &r.MatchOn, &r.NamePattern, &r.TagKey, &r.TagValue, &r.Priority, &enabled); err != nil {
			return nil, err
		}
		r.Enabled = enabled.Bool
		rules = append(rules, r)
	}
	return rules, rows.Err()
}

// ---------------------------------------------------------------------------
// Forced assignments
// ---------------------------------------------------------------------------

// SetAgentGroup pins an agent to a group (bypassing the auto-calculation). When
// the agent is already pinned, the existing row is updated.
func SetAgentGroup(database *sql.DB, agentID string, groupID int64, reason, actor string) error {
	res, err := database.Exec(`UPDATE agent_group_assignments SET group_id = ?, reason = ?, forced_by = ?, forced_at = CURRENT_TIMESTAMP WHERE agent_id = ?`, groupID, reason, actor, agentID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		_, err = database.Exec(`INSERT INTO agent_group_assignments (agent_id, group_id, reason, forced_by, forced_at) VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)`, agentID, groupID, reason, actor)
		if err != nil {
			return err
		}
	}
	// R3 — refresh the cached membership so the serving decision reflects the
	// force immediately (e.g. pulling a quarantined node out of quarantine),
	// rather than waiting for the monitor refresh.
	return RefreshAgentMembershipCache(database, agentID)
}

// ClearAgentGroup removes the forced assignment, so the node returns to the
// auto-calculation from the membership rules.
func ClearAgentGroup(database *sql.DB, agentID string) error {
	_, err := database.Exec(`DELETE FROM agent_group_assignments WHERE agent_id = ?`, agentID)
	if err != nil {
		return err
	}
	// R3 — refresh the cached membership so an unforced node lands correctly
	// right away: quarantine if it has no tag, orphan if it is tagged but matches
	// no rule, otherwise its rule-derived group.
	return RefreshAgentMembershipCache(database, agentID)
}

// GetAgentGroupAssignment returns the forced assignment of an agent, or nil.
func GetAgentGroupAssignment(database *sql.DB, agentID string) (*schema.GroupAssignment, error) {
	var a schema.GroupAssignment
	err := database.QueryRow(`SELECT a.agent_id, a.group_id, COALESCE(g.name, ''), COALESCE(a.reason, ''), COALESCE(a.forced_by, ''), COALESCE(a.forced_at, '')
		FROM agent_group_assignments a LEFT JOIN deployment_groups g ON g.id = a.group_id WHERE a.agent_id = ?`, agentID).
		Scan(&a.AgentID, &a.GroupID, &a.GroupName, &a.Reason, &a.ForcedBy, &a.ForcedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// ListGroupMembers returns the nodes that are currently members of a group:
// the forced ones plus the auto ones matching an enabled rule (deduplicated).
func ListGroupMembers(database *sql.DB, groupID int64) ([]schema.GroupAssignment, error) {
	forced, err := ListForcedGroupMembers(database, groupID)
	if err != nil {
		return nil, err
	}
	auto, err := ListAutoGroupMembers(database, groupID)
	if err != nil {
		return nil, err
	}
	return append(forced, auto...), nil
}

// ListForcedGroupMembers returns the nodes pinned to a group.
func ListForcedGroupMembers(database *sql.DB, groupID int64) ([]schema.GroupAssignment, error) {
	rows, err := database.Query(`SELECT a.agent_id, COALESCE(ag.node_name, ''), a.group_id, COALESCE(g.name, ''), COALESCE(a.reason, ''), COALESCE(a.forced_by, ''), COALESCE(a.forced_at, ''), COALESCE(ag.state, ''), COALESCE(ag.needs_recompile, 0)
		FROM agent_group_assignments a LEFT JOIN deployment_groups g ON g.id = a.group_id LEFT JOIN agents ag ON ag.agent_id = a.agent_id WHERE a.group_id = ?`, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []schema.GroupAssignment
	for rows.Next() {
		var a schema.GroupAssignment
		var state string
		var needsRecompile int
		if err := rows.Scan(&a.AgentID, &a.NodeName, &a.GroupID, &a.GroupName, &a.Reason, &a.ForcedBy, &a.ForcedAt, &state, &needsRecompile); err != nil {
			return nil, err
		}
		a.Status = agentConfigStatus(needsRecompile, state)
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListAutoGroupMembers resolves the nodes that belong to a group through the
// membership rules. A node belongs to exactly one effective group: the first
// enabled rule it matches across ALL groups (by priority), or its forced
// assignment. Nodes pinned to another group are therefore never returned here.
func ListAutoGroupMembers(database *sql.DB, groupID int64) ([]schema.GroupAssignment, error) {
	ids, err := ListAgentIDs(database)
	if err != nil {
		return nil, err
	}
	var out []schema.GroupAssignment
	for _, id := range ids {
		// A node pinned to a group is listed as a forced member of that group,
		// never as an auto member of this or any other group.
		if ass, err := GetAgentGroupAssignment(database, id); err != nil {
			return nil, fmt.Errorf("read the assignment of agent %s: %w", id, err)
		} else if ass != nil {
			continue
		}
		// A node belongs to one effective group: only include it here when the
		// global rule resolution assigns it to this group.
		auto, err := resolveAutoGroupID(database, id)
		if err != nil {
			return nil, err
		}
		if auto != groupID {
			continue
		}
		var nodeName, state string
		var needsRecompile int
		found, qerr := QueryOptional(database.QueryRow(`SELECT COALESCE(node_name, ''), COALESCE(state, ''), COALESCE(needs_recompile, 0) FROM agents WHERE agent_id = ?`, id), &nodeName, &state, &needsRecompile)
		if qerr != nil {
			return nil, fmt.Errorf("read agent %s for auto group membership: %w", id, qerr)
		}
		if !found {
			continue // agent vanished between listing and this read; not a member
		}
		out = append(out, schema.GroupAssignment{AgentID: id, NodeName: nodeName, GroupID: groupID, GroupName: groupNameFor(database, groupID), Status: agentConfigStatus(needsRecompile, state)})
	}
	return out, nil
}

// agentConfigStatus derives a node's configuration status relative to a group:
// "pending" when a recompilation is requested (or the config is not yet
// applied), "ok" when applied successfully, "ko" when the last apply failed.
func agentConfigStatus(needsRecompile int, state string) string {
	if needsRecompile > 0 {
		return "pending"
	}
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "success", "ok", "compliant":
		return "ok"
	case "failure":
		return "ko"
	default: // pending_apply, waiting_for_registration, pending_enroll, pending_reregistration, ""...
		return "pending"
	}
}

func groupNameFor(database *sql.DB, groupID int64) string {
	var name string
	found, err := QueryOptional(database.QueryRow(`SELECT COALESCE(name, '') FROM deployment_groups WHERE id = ?`, groupID), &name)
	if err != nil {
		logs.Errorf("[GROUPS] read group name %d: %v", groupID, err)
		return ""
	}
	if !found {
		return "" // group no longer exists; absence is normal
	}
	return name
}

// ---------------------------------------------------------------------------
// Orphaned group (nodes with no effective group)
// ---------------------------------------------------------------------------

// IsAgentOrphaned reports whether an agent has no effective group (no forced
// assignment and no enabled matching rule) but carries at least one tag, so it
// is served last (R3). A node with no tag at all is quarantined, not orphaned.
// It is fail-open on a database error (returns false); production serving and
// management-list paths must use AgentOrphanedState and fail closed.
func IsAgentOrphaned(database *sql.DB, agentID string) bool {
	g, q, err := resolveAgentMembership(database, agentID)
	return err == nil && g == nil && !q
}

// IsAgentQuarantined reports whether an agent has no tag and no effective group
// (no forced assignment and no enabled matching rule), so it must not be served
// any configuration (R3). It is fail-open on a database error (returns false);
// production serving and management-list paths must use AgentQuarantineState and
// fail closed (F9).
func IsAgentQuarantined(database *sql.DB, agentID string) bool {
	q, err := AgentQuarantineState(database, agentID)
	return err == nil && q
}

// AgentOrphanedState reports whether an agent has no effective group but carries
// at least one tag (orphaned, served last). It is the fail-closed counterpart of
// IsAgentOrphaned: a legacy database that predates the membership tables is
// treated as "not orphaned" (the same way AgentQuarantineState treats a missing
// table), but any other database error is returned so the caller can fail closed
// rather than silently under-reporting a management list/count.
func AgentOrphanedState(database *sql.DB, agentID string) (bool, error) {
	g, q, err := resolveAgentMembership(database, agentID)
	if err != nil {
		if isMissingTable(err) || isMissingColumn(err) {
			return false, nil
		}
		return false, err
	}
	return g == nil && !q, nil
}

// AgentQuarantineState reports whether an agent is quarantined (no tag and no
// effective group). It distinguishes a definitive "not quarantined" from a real
// database error: a legacy database that predates the quarantine feature has none
// of the membership tables, which is treated as "not quarantined" (the same way
// rolloutEnabled treats a missing dsc_settings table as off); any other error is
// returned so the caller can fail closed. Serving paths (ConfigurationContent,
// ModuleContent) must fail closed on a non-nil error (F9).
func AgentQuarantineState(database *sql.DB, agentID string) (bool, error) {
	_, q, err := resolveAgentMembership(database, agentID)
	if err != nil {
		if isMissingTable(err) || isMissingColumn(err) {
			return false, nil
		}
		return false, err
	}
	return q, nil
}

// ListOrphanedAgentIDs returns the agent_ids whose effective group is nil but
// that are tagged (orphaned, served last).
func ListOrphanedAgentIDs(database *sql.DB) ([]string, error) {
	ids, err := ListAgentIDs(database)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, id := range ids {
		orph, oerr := AgentOrphanedState(database, id)
		if oerr != nil {
			return nil, fmt.Errorf("read orphan state for agent %s: %w", id, oerr)
		}
		if orph {
			out = append(out, id)
		}
	}
	return out, nil
}

// CountOrphanedAgents returns the number of tagged nodes with no effective group.
func CountOrphanedAgents(database *sql.DB) (int, error) {
	ids, err := ListAgentIDs(database)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, id := range ids {
		orph, oerr := AgentOrphanedState(database, id)
		if oerr != nil {
			return 0, fmt.Errorf("read orphan state for agent %s: %w", id, oerr)
		}
		if orph {
			count++
		}
	}
	return count, nil
}

// OrphanedGroup returns the virtual "Orphaned" group (id=0). It is not stored
// in deployment_groups: MemberCount is computed live from the tagged nodes whose
// effective group is nil.
func OrphanedGroup(database *sql.DB) (schema.Group, error) {
	count, err := CountOrphanedAgents(database)
	if err != nil {
		return schema.Group{}, err
	}
	return schema.Group{ID: 0, Name: OrphanedGroupName, Orphaned: true, Position: 1 << 30, MemberCount: count}, nil
}

// ListOrphanedAgents returns the nodes that belong to the built-in "Orphaned"
// group (tagged, no effective group), with the same membership shape as a
// normal group.
func ListOrphanedAgents(database *sql.DB) ([]schema.GroupAssignment, error) {
	ids, err := ListAgentIDs(database)
	if err != nil {
		return nil, err
	}
	var out []schema.GroupAssignment
	for _, id := range ids {
		orph, oerr := AgentOrphanedState(database, id)
		if oerr != nil {
			return nil, fmt.Errorf("read orphan state for agent %s: %w", id, oerr)
		}
		if !orph {
			continue
		}
		var nodeName, state string
		var needsRecompile int
		found, qerr := QueryOptional(database.QueryRow(`SELECT COALESCE(node_name, ''), COALESCE(state, ''), COALESCE(needs_recompile, 0) FROM agents WHERE agent_id = ?`, id), &nodeName, &state, &needsRecompile)
		if qerr != nil {
			return nil, fmt.Errorf("read orphaned agent %s: %w", id, qerr)
		}
		if !found {
			continue // agent vanished between listing and this read
		}
		out = append(out, schema.GroupAssignment{AgentID: id, NodeName: nodeName, GroupName: OrphanedGroupName, Status: agentConfigStatus(needsRecompile, state)})
	}
	return out, nil
}

// ListQuarantinedAgentIDs returns the agent_ids that are quarantined (no tag).
func ListQuarantinedAgentIDs(database *sql.DB) ([]string, error) {
	ids, err := ListAgentIDs(database)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, id := range ids {
		q, qerr := AgentQuarantineState(database, id)
		if qerr != nil {
			return nil, fmt.Errorf("read quarantine state for agent %s: %w", id, qerr)
		}
		if q {
			out = append(out, id)
		}
	}
	return out, nil
}

// CountQuarantinedAgents returns the number of quarantined nodes (no tag).
func CountQuarantinedAgents(database *sql.DB) (int, error) {
	ids, err := ListAgentIDs(database)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, id := range ids {
		q, qerr := AgentQuarantineState(database, id)
		if qerr != nil {
			return 0, fmt.Errorf("read quarantine state for agent %s: %w", id, qerr)
		}
		if q {
			count++
		}
	}
	return count, nil
}

// QuarantineGroup returns the virtual "Quarantine" group (id=-1). It is not
// stored in deployment_groups: MemberCount is computed live from the nodes with
// no tag.
func QuarantineGroup(database *sql.DB) (schema.Group, error) {
	count, err := CountQuarantinedAgents(database)
	if err != nil {
		return schema.Group{}, err
	}
	return schema.Group{ID: QuarantineGroupID, Name: QuarantineGroupName, Quarantine: true, Position: 1<<30 + 1, MemberCount: count}, nil
}

// ListQuarantinedAgents returns the nodes that belong to the built-in
// "Quarantine" group (no tag), with the same membership shape as a normal group.
func ListQuarantinedAgents(database *sql.DB) ([]schema.GroupAssignment, error) {
	ids, err := ListAgentIDs(database)
	if err != nil {
		return nil, err
	}
	var out []schema.GroupAssignment
	for _, id := range ids {
		q, qerr := AgentQuarantineState(database, id)
		if qerr != nil {
			return nil, fmt.Errorf("read quarantine state for agent %s: %w", id, qerr)
		}
		if !q {
			continue
		}
		var nodeName, state string
		var needsRecompile int
		found, qerr := QueryOptional(database.QueryRow(`SELECT COALESCE(node_name, ''), COALESCE(state, ''), COALESCE(needs_recompile, 0) FROM agents WHERE agent_id = ?`, id), &nodeName, &state, &needsRecompile)
		if qerr != nil {
			return nil, fmt.Errorf("read quarantined agent %s: %w", id, qerr)
		}
		if !found {
			continue // agent vanished between listing and this read
		}
		out = append(out, schema.GroupAssignment{AgentID: id, NodeName: nodeName, GroupName: QuarantineGroupName, Status: agentConfigStatus(needsRecompile, state)})
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Resolving a node's effective group
// ---------------------------------------------------------------------------

// ruleMatchingGroup returns the effective group a node is auto-assigned to by
// the enabled membership rules, or nil when no enabled rule matches. It
// evaluates ALL enabled rules across groups, ordered by group position then
// rule priority, so a node resolves to exactly one effective group and can
// never be a member of two groups at once. Only "tag"/"both" rules can match
// (a bare "name" rule never does — R3). It is the first element of MatchingGroups;
// the overlap report and the write-time check use all of them (SEC2/F31).
func ruleMatchingGroup(database *sql.DB, nodeName string, tags map[string][]string) (*schema.ResolvedGroup, error) {
	all, err := MatchingGroups(database, nodeName, tags)
	if err != nil {
		return nil, err
	}
	if len(all) == 0 {
		return nil, nil
	}
	return &all[0], nil
}

// MatchingGroups returns every group whose enabled membership rule(s) match the
// node, ordered by group position (0 first), then rule priority, then rule id —
// the "matching priority" (SEC2/F31). A node normally resolves to exactly one
// effective group (ruleMatchingGroup returns the first element), but when tags
// overlap several rules the full list is what the overlap report and the
// tag-write confirmation need to flag the ambiguity. Only "tag"/"both" rules can
// match (a bare "name" rule never does — R3).
func MatchingGroups(database *sql.DB, nodeName string, tags map[string][]string) ([]schema.ResolvedGroup, error) {
	rows, err := database.Query(`SELECT r.group_id, r.match_on, COALESCE(r.name_pattern, ''), r.tag_key, COALESCE(r.tag_value, ''), g.name, g.position
		FROM group_rules r JOIN deployment_groups g ON g.id = r.group_id WHERE r.enabled = 1 ORDER BY g.position ASC, r.priority ASC, r.id ASC`)
	if err != nil {
		// A database (or test harness) that has not created the deployment-ring
		// tables has no rules to match; treat it as "no group matches" rather than
		// failing the whole call (the tag-write overlap check must not break a
		// legacy database that predates grouping).
		if isMissingTable(err) || isMissingColumn(err) {
			return nil, nil
		}
		return nil, err
	}
	defer rows.Close()

	var out []schema.ResolvedGroup
	seen := map[int64]bool{}
	for rows.Next() {
		var gid int64
		var matchOn, namePattern, tagKey, tagValue, gname string
		var pos int
		if err := rows.Scan(&gid, &matchOn, &namePattern, &tagKey, &tagValue, &gname, &pos); err != nil {
			continue
		}
		if seen[gid] {
			continue
		}
		if ruleMatchesNode(matchOn, namePattern, tagKey, tagValue, nodeName, tags) {
			out = append(out, schema.ResolvedGroup{ID: gid, Name: gname, Position: pos})
			seen[gid] = true
		}
	}
	return out, rows.Err()
}

// resolveAgentMembership returns the effective group of an agent (nil when none)
// and whether the agent is quarantined. The landing state of a node is decided
// by, in order: a forced assignment (always wins), the first matching enabled
// tag/both rule, then — when no rule matches — quarantine if the node has no
// tag, or orphan (served last) if it carries at least one tag (R3).
func resolveAgentMembership(database *sql.DB, agentID string) (*schema.ResolvedGroup, bool, error) {
	on, err := quarantineEnabled(database)
	if err != nil {
		return nil, false, err
	}
	return resolveAgentMembershipMode(database, agentID, on)
}

// resolveAgentMembershipMode is resolveAgentMembership decoupled from the
// quarantine switch, so the "would quarantine" count (F2) can be computed
// independently of the current switch value (a node that has no tag and no
// effective group is a would-quarantine candidate whether or not the switch is on).
func resolveAgentMembershipMode(database *sql.DB, agentID string, quarantineOn bool) (*schema.ResolvedGroup, bool, error) {
	// A forced assignment always wins.
	var r schema.ResolvedGroup
	err := database.QueryRow(`SELECT g.id, g.name, g.position FROM agent_group_assignments a JOIN deployment_groups g ON g.id = a.group_id WHERE a.agent_id = ?`, agentID).
		Scan(&r.ID, &r.Name, &r.Position)
	if err == nil {
		r.Forced = true
		return &r, false, nil
	}
	if err != sql.ErrNoRows {
		return nil, false, err
	}

	var nodeName string
	found, err := QueryOptional(database.QueryRow(`SELECT COALESCE(node_name, '') FROM agents WHERE agent_id = ?`, agentID), &nodeName)
	if err != nil {
		return nil, false, fmt.Errorf("read agent %s node name: %w", agentID, err)
	}
	if !found {
		// Agent deleted between listing and this read; treat as unresolvable.
		return nil, false, nil
	}
	tags, err := membershipTags(database, agentID)
	if err != nil {
		return nil, false, err
	}

	group, err := ruleMatchingGroup(database, nodeName, tags)
	if err != nil {
		return nil, false, err
	}
	if group != nil {
		return group, false, nil
	}
	if len(tags) == 0 {
		// No tag: not classifiable into a ring. The quarantine switch (F2) decides
		// whether the node is quarantined (never served) or treated as an Orphan
		// (served last, the pre-2.0.0 behaviour). Callers fail closed on an error.
		if quarantineOn {
			return nil, true, nil
		}
		return nil, false, nil
	}
	// Tagged but no rule matched: orphan (served last).
	return nil, false, nil
}

// CountWouldQuarantineAgents returns the number of active nodes that would be
// quarantined if the quarantine switch (F2) were enabled: active nodes with no
// tag, no forced assignment and no enabled matching rule. The settings API uses
// it to require an explicit confirmation before enabling the switch.
func CountWouldQuarantineAgents(database *sql.DB) (int, error) {
	ids, err := activeAgentIDs(database)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, id := range ids {
		_, q, err := resolveAgentMembershipMode(database, id, true)
		if err != nil {
			continue
		}
		if q {
			count++
		}
	}
	return count, nil
}

// ResolveAgentGroup returns the effective group of an agent: a forced
// assignment if present, otherwise the first enabled matching rule. It returns
// nil when the node is not in any real group (orphan or quarantine); use
// IsAgentQuarantined to distinguish quarantine.
func ResolveAgentGroup(database *sql.DB, agentID string) (*schema.ResolvedGroup, error) {
	g, _, err := resolveAgentMembership(database, agentID)
	return g, err
}

// resolveAutoGroupID returns the id of the group an unforced node belongs to
// through the membership rules, or 0 when no enabled rule matches. It is used to
// count/catalog real-ring members only; orphan and quarantined nodes return 0. A
// read error is returned: a member that silently disappears changes the progression
// and the version of its ring.
func resolveAutoGroupID(database *sql.DB, agentID string) (int64, error) {
	var nodeName string
	found, err := QueryOptional(database.QueryRow(`SELECT COALESCE(node_name, '') FROM agents WHERE agent_id = ?`, agentID), &nodeName)
	if err != nil {
		return 0, fmt.Errorf("read agent %s: %w", agentID, err)
	}
	if !found {
		return 0, nil // agent no longer exists
	}
	tags, err := membershipTags(database, agentID)
	if err != nil {
		return 0, err
	}
	g, err := ruleMatchingGroup(database, nodeName, tags)
	if err != nil || g == nil {
		return 0, err
	}
	return g.ID, nil
}

// membershipTags reads the tags that decide the ring of a node. A database without
// the tag table has no tags; any other error is returned.
func membershipTags(database *sql.DB, agentID string) (map[string][]string, error) {
	tags, err := GetAgentTags(database, agentID)
	if err != nil && !isMissingTable(err) {
		return nil, fmt.Errorf("read tags of agent %s: %w", agentID, err)
	}
	return tags, nil
}

// MatchingGroupsAfterTagAdd returns the matched groups a node would resolve to if
// the given tag key/value were added, WITHOUT writing it. It is used by the
// tag-write overlap check (SEC2/F31) to decide whether adding a tag would make
// the node match rules of two rings.
func MatchingGroupsAfterTagAdd(database *sql.DB, agentID, key, value string) ([]schema.ResolvedGroup, error) {
	var nodeName string
	found, err := QueryOptional(database.QueryRow(`SELECT COALESCE(node_name, '') FROM agents WHERE agent_id = ?`, agentID), &nodeName)
	if err != nil {
		return nil, fmt.Errorf("read agent %s node name: %w", agentID, err)
	}
	if !found {
		return nil, nil // agent no longer exists; no groups change
	}
	tags, err := GetAgentTags(database, agentID)
	if err != nil {
		return nil, err
	}
	key = normalizeTagKey(key)
	next := make(map[string][]string, len(tags))
	for k, vs := range tags {
		next[k] = append([]string(nil), vs...)
	}
	next[key] = append(next[key], value)
	return MatchingGroups(database, nodeName, next)
}

// listTransitiveDependents returns the set of group ids that transitively depend
// on groupID in the deployment-ring DAG (group_dependencies). A ring B depends on
// ring A when A must release first; A is then "upstream" of B. The overlap report
// flags HIGH when the resolved (winning) ring is upstream of another matched ring,
// i.e. the node is served from a ring that releases before a ring it also matches.
func listTransitiveDependents(database *sql.DB, groupID int64) (map[int64]bool, error) {
	seen := map[int64]bool{}
	queue := []int64{groupID}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		deps, err := ListGroupDependents(database, cur)
		if err != nil {
			return nil, err
		}
		for _, d := range deps {
			if seen[d] {
				continue
			}
			seen[d] = true
			queue = append(queue, d)
		}
	}
	return seen, nil
}

// ListOverlapNodes returns every non-deleted node whose tags match the membership
// rules of more than one ring, with the ring it resolves to (first match) and the
// others it also matches. High flags a node whose resolved ring is upstream of
// another matched ring in the release order (a precedence that releases the node
// before that upstream ring validated the version). It is the backing data for
// GET /api/v1/groups/overlaps (SEC2/F31).
func ListOverlapNodes(database *sql.DB) ([]schema.GroupOverlap, error) {
	ids, err := activeAgentIDs(database)
	if err != nil {
		return nil, err
	}
	var out []schema.GroupOverlap
	for _, agentID := range ids {
		var nodeName string
		found, qerr := QueryOptional(database.QueryRow(`SELECT COALESCE(node_name, '') FROM agents WHERE agent_id = ?`, agentID), &nodeName)
		if qerr != nil {
			return nil, fmt.Errorf("read overlapping agent %s: %w", agentID, qerr)
		}
		if !found {
			continue // agent vanished between listing and this read
		}
		tags, _ := GetAgentTags(database, agentID)
		all, err := MatchingGroups(database, nodeName, tags)
		if err != nil {
			continue
		}
		if len(all) < 2 {
			continue
		}
		winner := all[0]
		dependents, err := listTransitiveDependents(database, winner.ID)
		if err != nil {
			return nil, err
		}
		high := false
		others := []string{}
		for _, g := range all[1:] {
			others = append(others, g.Name)
			if dependents[g.ID] {
				high = true
			}
		}
		out = append(out, schema.GroupOverlap{
			AgentID:  agentID,
			NodeName: nodeName,
			Resolved: winner.Name,
			WinnerID: winner.ID,
			Others:   others,
			High:     high,
		})
	}
	return out, nil
}

// ruleMatchesNode evaluates a membership rule against a node's name and tags.
// Only "tag" and "both" (tag AND name regex) are allowed. A bare "name" rule is
// never accepted: the node declares its own name at registration, so a name
// alone is trustable for nothing (R3). "both" with an empty tag key matches
// nothing (tagsMatchRule returns false), so a migrated legacy `name` rule stays
// inert until an admin adds a tag.
func ruleMatchesNode(matchOn, namePattern, tagKey, tagValue, nodeName string, tags map[string][]string) bool {
	switch matchOn {
	case "tag":
		return tagsMatchRule(tags, tagKey, tagValue)
	case "both":
		return nameMatchesRule(nodeName, namePattern) && tagsMatchRule(tags, tagKey, tagValue)
	case "name":
		// Legacy / defensively: never match on a bare name.
		return false
	}
	return false
}

// CountAgentsMatchingGroupRule returns how many (non-deleted) agents a
// membership rule would match. It is used to warn an operator when a rule
// matches no node (a name-pattern typo, or a rule for a ring that has no nodes),
// which would otherwise silently leave the ring empty and (with
// empty_dependency=block) block every downstream ring.
func CountAgentsMatchingGroupRule(database *sql.DB, matchOn, namePattern, tagKey, tagValue string) (int, error) {
	rows, err := database.Query(`SELECT agent_id FROM agents WHERE deleted_at IS NULL`)
	if err != nil {
		return 0, err
	}
	// Collect the ids first and close the cursor before running any nested query
	// (a held cursor combined with a single-connection pool would deadlock).
	var ids []string
	for rows.Next() {
		var agentID string
		if err := rows.Scan(&agentID); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, agentID)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	count := 0
	for _, agentID := range ids {
		var nodeName string
		found, qerr := QueryOptional(database.QueryRow(`SELECT COALESCE(node_name, '') FROM agents WHERE agent_id = ?`, agentID), &nodeName)
		if qerr != nil {
			return 0, fmt.Errorf("read agent %s for rule match: %w", agentID, qerr)
		}
		if !found {
			continue // agent vanished between listing and this read
		}
		tags, _ := GetAgentTags(database, agentID)
		if ruleMatchesNode(matchOn, namePattern, tagKey, tagValue, nodeName, tags) {
			count++
		}
	}
	return count, nil
}

// compiledNameRegex caches the compiled "(?i)"+pattern regex per pattern string,
// so a name rule is compiled once per pattern rather than on every membership
// resolution / pull. Keyed by the pattern string, so editing a pattern simply
// produces a new key (a freshly compiled regex) with no invalidation needed.
var compiledNameRegex sync.Map // pattern string -> *regexp.Regexp

// nameMatchesRule tests a node name against a (case-insensitive) regex.
func nameMatchesRule(nodeName, pattern string) bool {
	if pattern == "" {
		return false
	}
	full := "(?i)" + pattern
	if v, ok := compiledNameRegex.Load(full); ok {
		return v.(*regexp.Regexp).MatchString(nodeName)
	}
	re, err := regexp.Compile(full)
	if err != nil {
		return false
	}
	compiledNameRegex.Store(full, re)
	return re.MatchString(nodeName)
}

// tagsMatchRule tests a node's tags against a key/value expectation. An empty
// tag_value matches any non-empty value under the key. The key is looked up by
// its normalized (lower-cased) form, so a rule key `Env` matches a tag stored as
// `env` and vice-versa (SEC2/F31): the value comparison was already
// case-insensitive, and now so is the key lookup. The map is scanned for a
// normalized-key match so a directly-constructed map (not read via GetAgentTags,
// which lower-cases) also behaves case-insensitively.
func tagsMatchRule(tags map[string][]string, key, value string) bool {
	if key == "" {
		return false
	}
	want := normalizeTagKey(key)
	var vals []string
	if v, ok := tags[want]; ok {
		vals = v
	} else {
		for k, v := range tags {
			if normalizeTagKey(k) == want {
				vals = v
				break
			}
		}
	}
	if vals == nil {
		return false
	}
	for _, v := range vals {
		if value == "" {
			if v != "" {
				return true
			}
			continue
		}
		if strings.EqualFold(v, value) {
			return true
		}
	}
	return false
}

// ListAgentIDs returns all agent_ids (active and deleted).
func ListAgentIDs(database *sql.DB) ([]string, error) {
	rows, err := database.Query(`SELECT agent_id FROM agents`)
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
