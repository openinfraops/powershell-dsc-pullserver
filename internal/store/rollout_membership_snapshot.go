package store

// Issue #15: resolve fleet membership and per-node configuration state ONCE per
// rollout monitor tick, with a constant number of SQL statements (O(1) queries,
// O(nodes) in-memory work) instead of re-resolving rules and reading agent rows
// inside every per-ring loop (ListGroups/CountGroupMembers, listRingMembers,
// ringSnapshot, nothingToDeploy, refreshMembershipCache).
//
// The cache is scoped to a single RunRolloutMonitor pass; public helpers keep
// their original behaviour when no cache is supplied, so API and unit-test
// callers are unaffected.

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"sort"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
)

type rolloutAgentState struct {
	nodeName           string
	state              string
	deleted            bool
	maintenance        bool
	effectiveGroupID   int64
	quarantined        bool
	appliedChecksum    string
	hasErrorLastReport bool
}

type rolloutMembershipRule struct {
	groupID     int64
	groupName   string
	position    int
	matchOn     string
	namePattern string
	tagKey      string
	tagValue    string
}

type ringSnapshotValue struct {
	version string
	nodes   map[string]string
}

type rolloutTickCache struct {
	db          *sql.DB
	agents      map[string]rolloutAgentState
	agentOrder  []string // stable order for cache writes
	tags        map[string]map[string][]string
	forcedCount map[int64]int
	forcedGroup map[string]int64
	autoGroup   map[string]int64
	rules       []rolloutMembershipRule
	quarantine  bool

	configNames map[string]string // agentID -> first configuration name (fallback nodeName)
	checksums   map[string]string // configName -> current MOF checksum
	ringCache   map[int64]ringSnapshotValue
}

// afterFleetRead runs after each read of a snapshot, with the number of reads left. A test
// uses it to change the fleet during a pass.
var afterFleetRead = func(left int) {}

// loadRolloutTickCache reads the whole fleet and all membership rules in a fixed
// number of queries, then resolves each agent's effective group in memory.
func loadRolloutTickCache(database *sql.DB) (*rolloutTickCache, error) {
	c := &rolloutTickCache{
		db:          database,
		agents:      map[string]rolloutAgentState{},
		tags:        map[string]map[string][]string{},
		forcedCount: map[int64]int{},
		forcedGroup: map[string]int64{},
		autoGroup:   map[string]int64{},
		configNames: map[string]string{},
		checksums:   map[string]string{},
		ringCache:   map[int64]ringSnapshotValue{},
	}
	// The nodes come first: refreshMembershipWrites compares them with the database to see
	// whether an administrator moved a node after the rest was read.
	reads := []func() error{c.loadAgents, c.loadQuarantine, c.loadForcedAssignments, c.loadTags, c.loadRules, c.loadConfigNames}
	for i, read := range reads {
		if err := read(); err != nil {
			return nil, err
		}
		afterFleetRead(len(reads) - 1 - i)
	}
	c.resolveAutoGroups()
	return c, nil
}

// reload takes the snapshot again, for a decision that could rest on a change made since
// the start of the pass. Without a snapshot, every read is already live.
func (c *rolloutTickCache) reload() (*rolloutTickCache, error) {
	if c == nil {
		return nil, nil
	}
	return loadRolloutTickCache(c.db)
}

// loadQuarantine reads whether the nodes without a tag are quarantined.
func (c *rolloutTickCache) loadQuarantine() (err error) {
	c.quarantine, err = quarantineEnabled(c.db)
	return err
}

// loadForcedAssignments reads the nodes pinned to a group.
func (c *rolloutTickCache) loadForcedAssignments() error {
	rows, err := c.db.Query(`SELECT agent_id, group_id FROM agent_group_assignments`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var gid int64
		if err := rows.Scan(&id, &gid); err != nil {
			return err
		}
		c.forcedGroup[id] = gid
		c.forcedCount[gid]++
	}
	return rows.Err()
}

// loadAgents reads the state of every node, deleted ones included.
func (c *rolloutTickCache) loadAgents() error {
	rows, err := c.db.Query(`SELECT agent_id, COALESCE(node_name, ''), COALESCE(state, ''), deleted_at, maintenance,
		COALESCE(effective_group_id, 0), COALESCE(quarantined, 0), COALESCE(applied_config_checksum, ''),
		COALESCE(has_error_last_report, 0) FROM agents`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var a rolloutAgentState
		var deletedAt, maintenance interface{}
		var quarantined, hasError int
		if err := rows.Scan(&id, &a.nodeName, &a.state, &deletedAt, &maintenance,
			&a.effectiveGroupID, &quarantined, &a.appliedChecksum, &hasError); err != nil {
			return err
		}
		a.deleted = deletedAt != nil
		a.maintenance = maintenanceTruthy(maintenance)
		a.quarantined = quarantined != 0
		a.hasErrorLastReport = hasError != 0
		c.agents[id] = a
		c.agentOrder = append(c.agentOrder, id)
	}
	return rows.Err()
}

// loadTags reads the tags of every node. A database without the table has no tag.
func (c *rolloutTickCache) loadTags() error {
	rows, err := c.db.Query(`SELECT agent_id, tag_key, tag_value FROM agent_tags`)
	if err != nil {
		if isMissingTable(err) {
			return nil
		}
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, key, value string
		if err := rows.Scan(&id, &key, &value); err != nil {
			return err
		}
		if c.tags[id] == nil {
			c.tags[id] = map[string][]string{}
		}
		k := normalizeTagKey(key)
		c.tags[id][k] = append(c.tags[id][k], value)
	}
	return rows.Err()
}

// loadRules reads the enabled rules, in the order in which they apply. A database that
// predates the deployment rings has no rule.
func (c *rolloutTickCache) loadRules() error {
	rows, err := c.db.Query(`SELECT r.group_id, g.name, g.position, r.match_on, COALESCE(r.name_pattern, ''),
		r.tag_key, COALESCE(r.tag_value, '')
		FROM group_rules r JOIN deployment_groups g ON g.id = r.group_id
		WHERE r.enabled = 1 ORDER BY g.position ASC, r.priority ASC, r.id ASC`)
	if err != nil {
		if isMissingTable(err) || isMissingColumn(err) {
			return nil
		}
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var r rolloutMembershipRule
		if err := rows.Scan(&r.groupID, &r.groupName, &r.position, &r.matchOn, &r.namePattern, &r.tagKey, &r.tagValue); err != nil {
			return err
		}
		c.rules = append(c.rules, r)
	}
	return rows.Err()
}

// loadConfigNames reads the first configuration linked to each node. The database sorts the
// names, as in agentConfigName: SQL Server ignores the case and Go does not.
func (c *rolloutTickCache) loadConfigNames() error {
	rows, err := c.db.Query(`SELECT agent_id, configuration_name FROM agent_configurations ORDER BY agent_id, configuration_name`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return err
		}
		if _, ok := c.configNames[id]; !ok {
			c.configNames[id] = name
		}
	}
	return rows.Err()
}

// resolveAutoGroups resolves membership once for the entire fleet, mirroring
// resolveAgentMembershipMode / ruleMatchingGroup / MatchingGroups.
func (c *rolloutTickCache) resolveAutoGroups() {
	for _, id := range c.agentOrder {
		if _, forced := c.forcedGroup[id]; forced {
			continue
		}
		for _, r := range c.rules {
			if ruleMatchesNode(r.matchOn, r.namePattern, r.tagKey, r.tagValue, c.agents[id].nodeName, c.tags[id]) {
				c.autoGroup[id] = r.groupID
				break
			}
		}
	}
}

func maintenanceTruthy(v interface{}) bool {
	switch m := v.(type) {
	case bool:
		return m
	case int64:
		return m != 0
	case int:
		return m != 0
	case float64:
		return m != 0
	case []byte:
		return string(m) != "0" && string(m) != ""
	case string:
		return m != "0" && m != ""
	}
	return false
}

// memberGroupID is the effective group of an agent (0 when none), mirroring
// CountGroupMembers / ListGroupMembers: forced assignment first, then the first
// matching enabled rule.
func (c *rolloutTickCache) memberGroupID(agentID string) int64 {
	if gid, ok := c.forcedGroup[agentID]; ok {
		return gid
	}
	return c.autoGroup[agentID]
}

// countOf mirrors CountGroupMembers without any per-node query.
func (c *rolloutTickCache) countOf(groupID int64) int {
	count := c.forcedCount[groupID]
	for id := range c.agents {
		if _, forced := c.forcedGroup[id]; !forced && c.autoGroup[id] == groupID {
			count++
		}
	}
	return count
}

// membersOf mirrors listRingMembers(database, groupID, forVersion) using the
// single-pass membership resolution (forced assignments + rules).
func (c *rolloutTickCache) membersOf(groupID int64, forVersion bool) []groupMember {
	var out []groupMember
	for _, id := range c.agentOrder {
		if c.memberGroupID(id) != groupID {
			continue
		}
		a := c.agents[id]
		if a.deleted {
			continue
		}
		if !forVersion && (a.maintenance || !agentEnrolled(a.state)) {
			continue
		}
		out = append(out, groupMember{AgentID: id, NodeName: a.nodeName})
	}
	return out
}

// refreshMembershipWrites updates agents.effective_group_id / quarantined in one
// pass over the cached fleet, writing only rows whose value actually changed.
// It replaces the bounded round-robin refresh inside RunRolloutMonitor: because
// membership is now resolved with O(1) queries, a full pass costs no extra SQL
// and removes staleness within a tick.
func (c *rolloutTickCache) refreshMembershipWrites(database *sql.DB) (int, error) {
	processed := 0
	for _, id := range c.agentOrder {
		a := c.agents[id]
		if a.deleted {
			continue
		}
		var wantGroup *int64
		quarantined := false
		if gid, forced := c.forcedGroup[id]; forced {
			wantGroup = &gid
		} else if auto, ok := c.autoGroup[id]; ok && auto != 0 {
			wantGroup = &auto
		} else if len(c.tags[id]) == 0 {
			quarantined = c.quarantine
		}
		wantGID := int64(0)
		var ringValue interface{}
		if wantGroup != nil {
			wantGID, ringValue = *wantGroup, *wantGroup
		}
		if wantGID == a.effectiveGroupID && quarantined == a.quarantined {
			continue
		}
		// Only if nobody moved the node since the snapshot. The assignment is compared too:
		// an administrator can choose the ring where the node already was.
		if _, err := database.Exec(`UPDATE agents SET effective_group_id = ?, quarantined = ?
			WHERE agent_id = ? AND COALESCE(effective_group_id, 0) = ? AND COALESCE(quarantined, 0) = ?
				AND COALESCE((SELECT f.group_id FROM agent_group_assignments f WHERE f.agent_id = agents.agent_id), 0) = ?`,
			ringValue, boolInt(quarantined), id, a.effectiveGroupID, boolInt(a.quarantined), c.forcedGroup[id]); err != nil {
			return processed, err
		}
		processed++
	}
	return processed, nil
}

// orphanedGroup and quarantineGroup mirror OrphanedGroup / QuarantineGroup
// using the single-pass membership resolution (the virtual groups are skipped
// by the monitor's ring loop, so only their MemberCount matters here).
func (c *rolloutTickCache) orphanedGroup() schema.Group {
	count := 0
	for id := range c.agents {
		if _, forced := c.forcedGroup[id]; forced {
			continue
		}
		if c.autoGroup[id] == 0 && len(c.tags[id]) > 0 {
			count++
		}
	}
	return schema.Group{ID: 0, Name: OrphanedGroupName, Orphaned: true, Position: 1 << 30, MemberCount: count}
}

func (c *rolloutTickCache) quarantineGroup() schema.Group {
	count := 0
	if c.quarantine {
		for id := range c.agents {
			if _, forced := c.forcedGroup[id]; forced {
				continue
			}
			if c.autoGroup[id] == 0 && len(c.tags[id]) == 0 {
				count++
			}
		}
	}
	return schema.Group{ID: QuarantineGroupID, Name: QuarantineGroupName, Quarantine: true, Position: 1<<30 + 1, MemberCount: count}
}

func (c *rolloutTickCache) configName(agentID string) string {
	if name := c.configNames[agentID]; name != "" {
		return name
	}
	return c.agents[agentID].nodeName
}

// checksum mirrors configurationChecksum, with one read per configuration. An error is
// returned and not kept: an empty checksum means that the configuration does not exist.
func (c *rolloutTickCache) checksum(configName string) (string, error) {
	if strings.TrimSpace(configName) == "" {
		return "", nil
	}
	key := strings.ToLower(configName)
	if got, ok := c.checksums[key]; ok {
		return got, nil
	}
	got, err := configurationChecksum(c.db, configName)
	if err != nil {
		return "", err
	}
	c.checksums[key] = got
	return got, nil
}

func (c *rolloutTickCache) targetChecksum(agentID string) (string, error) {
	return c.checksum(c.configName(agentID))
}

// ringSnapshot mirrors ringSnapshot using cached membership, config links and
// current checksums (one lookup per distinct configuration, memoized per ring). As there, a
// checksum that cannot be read counts as empty; that version is not memoized.
func (c *rolloutTickCache) ringSnapshot(groupID int64) (string, map[string]string) {
	if got, ok := c.ringCache[groupID]; ok {
		return got.version, got.nodes
	}
	members := c.membersOf(groupID, true)
	digest := func(s string) string {
		h := sha256.Sum256([]byte(s))
		return strings.ToUpper(hex.EncodeToString(h[:]))
	}
	parts := make([]string, 0, len(members))
	nodes := make(map[string]string, len(members))
	unreadable := map[string]bool{} // read once per ring, not once per node
	for _, m := range members {
		cfg := c.configName(m.AgentID)
		checksum := ""
		if !unreadable[cfg] {
			var err error
			if checksum, err = c.checksum(cfg); err != nil {
				unreadable[cfg] = true
			}
		}
		parts = append(parts, cfg+":"+checksum)
		nodes[m.AgentID] = ringMemberDigest(cfg, checksum)
	}
	sort.Strings(parts)
	version := digest(strings.Join(parts, "|"))
	if len(unreadable) == 0 {
		c.ringCache[groupID] = ringSnapshotValue{version: version, nodes: nodes}
	}
	return version, nodes
}
