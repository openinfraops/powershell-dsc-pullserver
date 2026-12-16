package db

import (
	"database/sql"
	"regexp"
	"strings"
	"sync"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
)

// ---------------------------------------------------------------------------
// Groups (deployment rings)
// ---------------------------------------------------------------------------

// OrphanedGroupName is the name of the built-in, virtual "Orphaned" group
// (id=0): it holds every node whose effective group is nil (no forced
// assignment and no enabled matching rule). It is not stored in the
// database and cannot be deleted or edited.
const OrphanedGroupName = "Orphaned"

// CreateGroup inserts a group and returns its id.
func CreateGroup(database *sql.DB, name, description string, position int) (int64, error) {
	res, err := database.Exec(`INSERT INTO deployment_groups (name, description, position) VALUES (?, ?, ?)`, name, description, position)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateGroup updates a group's name, description and position.
func UpdateGroup(database *sql.DB, id int64, name, description string, position int) error {
	_, err := database.Exec(`UPDATE deployment_groups SET name = ?, description = ?, position = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, name, description, position, id)
	return err
}

// DeleteGroup removes a group together with its rules and forced assignments,
// so the deletion satisfies foreign keys on both SQLite and SQL Server.
func DeleteGroup(database *sql.DB, id int64) error {
	if _, err := database.Exec(`DELETE FROM group_rules WHERE group_id = ?`, id); err != nil {
		return err
	}
	if _, err := database.Exec(`DELETE FROM agent_group_assignments WHERE group_id = ?`, id); err != nil {
		return err
	}
	_, err := database.Exec(`DELETE FROM deployment_groups WHERE id = ?`, id)
	return err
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
		if mc, err := CountGroupMembers(database, groups[i].ID); err == nil {
			groups[i].MemberCount = mc
		}
	}

	// Append the built-in, non-deletable "Orphaned" group: every node whose
	// effective group is nil. It sorts last (id=0, virtual).
	if og, err := OrphanedGroup(database); err == nil {
		groups = append(groups, og)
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
		if ass, err := GetAgentGroupAssignment(database, id); err == nil && ass != nil {
			continue
		}
		if resolveAutoGroupID(database, id) == groupID {
			count++
		}
	}
	return count, nil
}

// ---------------------------------------------------------------------------
// Group rules
// ---------------------------------------------------------------------------

// CreateGroupRule inserts a membership rule and returns its id.
func CreateGroupRule(database *sql.DB, groupID int64, matchOn, namePattern, tagKey, tagValue string, priority int, enabled bool) (int64, error) {
	res, err := database.Exec(`INSERT INTO group_rules (group_id, match_on, name_pattern, tag_key, tag_value, priority, enabled) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		groupID, matchOn, namePattern, tagKey, tagValue, priority, enabled)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateGroupRule updates a membership rule.
func UpdateGroupRule(database *sql.DB, ruleID, groupID int64, matchOn, namePattern, tagKey, tagValue string, priority int, enabled bool) error {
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
	var enabled int
	err := database.QueryRow(`SELECT id, group_id, match_on, COALESCE(name_pattern, ''), COALESCE(tag_key, ''), COALESCE(tag_value, ''), COALESCE(priority, 0), enabled FROM group_rules WHERE id = ?`, ruleID).
		Scan(&r.ID, &r.GroupID, &r.MatchOn, &r.NamePattern, &r.TagKey, &r.TagValue, &r.Priority, &enabled)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.Enabled = enabled == 1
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
		var enabled int
		if err := rows.Scan(&r.ID, &r.GroupID, &r.MatchOn, &r.NamePattern, &r.TagKey, &r.TagValue, &r.Priority, &enabled); err != nil {
			return nil, err
		}
		r.Enabled = enabled == 1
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
	}
	return err
}

// ClearAgentGroup removes the forced assignment, so the node returns to the
// auto-calculation from the membership rules.
func ClearAgentGroup(database *sql.DB, agentID string) error {
	_, err := database.Exec(`DELETE FROM agent_group_assignments WHERE agent_id = ?`, agentID)
	return err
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
		if ass, err := GetAgentGroupAssignment(database, id); err == nil && ass != nil {
			continue
		}
		// A node belongs to one effective group: only include it here when the
		// global rule resolution assigns it to this group.
		if resolveAutoGroupID(database, id) != groupID {
			continue
		}
		var nodeName, state string
		var needsRecompile int
		_ = database.QueryRow(`SELECT COALESCE(node_name, ''), COALESCE(state, ''), COALESCE(needs_recompile, 0) FROM agents WHERE agent_id = ?`, id).Scan(&nodeName, &state, &needsRecompile)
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
	_ = database.QueryRow(`SELECT COALESCE(name, '') FROM deployment_groups WHERE id = ?`, groupID).Scan(&name)
	return name
}

// ---------------------------------------------------------------------------
// Orphaned group (nodes with no effective group)
// ---------------------------------------------------------------------------

// IsAgentOrphaned reports whether an agent has no effective group (no forced
// assignment and no enabled matching rule).
func IsAgentOrphaned(database *sql.DB, agentID string) bool {
	res, err := ResolveAgentGroup(database, agentID)
	return err == nil && res == nil
}

// ListOrphanedAgentIDs returns the agent_ids whose effective group is nil.
func ListOrphanedAgentIDs(database *sql.DB) ([]string, error) {
	ids, err := ListAgentIDs(database)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, id := range ids {
		if IsAgentOrphaned(database, id) {
			out = append(out, id)
		}
	}
	return out, nil
}

// CountOrphanedAgents returns the number of nodes with no effective group.
func CountOrphanedAgents(database *sql.DB) (int, error) {
	ids, err := ListAgentIDs(database)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, id := range ids {
		if IsAgentOrphaned(database, id) {
			count++
		}
	}
	return count, nil
}

// OrphanedGroup returns the virtual "Orphaned" group (id=0). It is not stored
// in deployment_groups: MemberCount is computed live from the nodes whose
// effective group is nil.
func OrphanedGroup(database *sql.DB) (schema.Group, error) {
	count, err := CountOrphanedAgents(database)
	if err != nil {
		return schema.Group{}, err
	}
	return schema.Group{ID: 0, Name: OrphanedGroupName, Orphaned: true, Position: 1 << 30, MemberCount: count}, nil
}

// ListOrphanedAgents returns the nodes that belong to the built-in "Orphaned"
// group (no effective group), with the same membership shape as a normal group.
func ListOrphanedAgents(database *sql.DB) ([]schema.GroupAssignment, error) {
	ids, err := ListAgentIDs(database)
	if err != nil {
		return nil, err
	}
	var out []schema.GroupAssignment
	for _, id := range ids {
		if !IsAgentOrphaned(database, id) {
			continue
		}
		var nodeName, state string
		var needsRecompile int
		_ = database.QueryRow(`SELECT COALESCE(node_name, ''), COALESCE(state, ''), COALESCE(needs_recompile, 0) FROM agents WHERE agent_id = ?`, id).Scan(&nodeName, &state, &needsRecompile)
		out = append(out, schema.GroupAssignment{AgentID: id, NodeName: nodeName, GroupName: OrphanedGroupName, Status: agentConfigStatus(needsRecompile, state)})
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Resolving a node's effective group
// ---------------------------------------------------------------------------

// ResolveAgentGroup returns the effective group of an agent: a forced
// assignment if present, otherwise the first enabled matching rule. It returns
// nil when the node is not in any group.
func ResolveAgentGroup(database *sql.DB, agentID string) (*schema.ResolvedGroup, error) {
	// A forced assignment always wins.
	var r schema.ResolvedGroup
	err := database.QueryRow(`SELECT g.id, g.name, g.position FROM agent_group_assignments a JOIN deployment_groups g ON g.id = a.group_id WHERE a.agent_id = ?`, agentID).
		Scan(&r.ID, &r.Name, &r.Position)
	if err == nil {
		r.Forced = true
		return &r, nil
	}
	if err != sql.ErrNoRows {
		return nil, err
	}

	var nodeName string
	_ = database.QueryRow(`SELECT COALESCE(node_name, '') FROM agents WHERE agent_id = ?`, agentID).Scan(&nodeName)
	tags, _ := GetAgentTags(database, agentID)

	rows, err := database.Query(`SELECT r.id, r.group_id, r.match_on, COALESCE(r.name_pattern, ''), COALESCE(r.tag_key, ''), COALESCE(r.tag_value, ''), COALESCE(r.priority, 0), r.enabled, g.name, g.position
		FROM group_rules r JOIN deployment_groups g ON g.id = r.group_id WHERE r.enabled = 1 ORDER BY g.position ASC, r.priority ASC, r.id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var rid, gid int64
		var matchOn, namePattern, tagKey, tagValue, gname string
		var priority, pos int
		var enabled int
		if err := rows.Scan(&rid, &gid, &matchOn, &namePattern, &tagKey, &tagValue, &priority, &enabled, &gname, &pos); err != nil {
			continue
		}
		if enabled == 1 && ruleMatchesNode(matchOn, namePattern, tagKey, tagValue, nodeName, tags) {
			return &schema.ResolvedGroup{ID: gid, Name: gname, Position: pos}, nil
		}
	}
	return nil, nil
}

// resolveAutoGroupID returns the id of the group an unforced node belongs to
// through the membership rules, or 0 when no enabled rule matches. It evaluates
// ALL enabled rules across groups (ordered by priority), so a node resolves to
// exactly one effective group and can never be a member of two groups at once.
func resolveAutoGroupID(database *sql.DB, agentID string) int64 {
	var nodeName string
	_ = database.QueryRow(`SELECT COALESCE(node_name, '') FROM agents WHERE agent_id = ?`, agentID).Scan(&nodeName)
	tags, _ := GetAgentTags(database, agentID)

	rows, err := database.Query(`SELECT r.group_id, r.match_on, COALESCE(r.name_pattern, ''), COALESCE(r.tag_key, ''), COALESCE(r.tag_value, '')
		FROM group_rules r JOIN deployment_groups g ON g.id = r.group_id WHERE r.enabled = 1 ORDER BY g.position ASC, r.priority ASC, r.id ASC`)
	if err != nil {
		return 0
	}
	defer rows.Close()

	for rows.Next() {
		var gid int64
		var matchOn, namePattern, tagKey, tagValue string
		if err := rows.Scan(&gid, &matchOn, &namePattern, &tagKey, &tagValue); err != nil {
			continue
		}
		if ruleMatchesNode(matchOn, namePattern, tagKey, tagValue, nodeName, tags) {
			return gid
		}
	}
	return 0
}

// ruleMatchesNode evaluates a rule against a node's name and tags.
func ruleMatchesNode(matchOn, namePattern, tagKey, tagValue, nodeName string, tags map[string][]string) bool {
	switch matchOn {
	case "name":
		return nameMatchesRule(nodeName, namePattern)
	case "tag":
		return tagsMatchRule(tags, tagKey, tagValue)
	case "both":
		return nameMatchesRule(nodeName, namePattern) && tagsMatchRule(tags, tagKey, tagValue)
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
		_ = database.QueryRow(`SELECT COALESCE(node_name, '') FROM agents WHERE agent_id = ?`, agentID).Scan(&nodeName)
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
// tag_value matches any non-empty value under the key.
func tagsMatchRule(tags map[string][]string, key, value string) bool {
	if key == "" {
		return false
	}
	vals, ok := tags[key]
	if !ok {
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
