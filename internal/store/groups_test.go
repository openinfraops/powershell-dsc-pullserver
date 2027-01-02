package store

import (
	"database/sql"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
	_ "modernc.org/sqlite"
)

// setupGroupsDB creates the tables needed by the deployment-group logic plus a
// couple of agents and tags.
func setupGroupsDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	database.SetMaxOpenConns(1)

	stmts := []string{
		`CREATE TABLE deployment_groups (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, description TEXT, position INTEGER DEFAULT 0)`,
		`CREATE TABLE group_rules (id INTEGER PRIMARY KEY AUTOINCREMENT, group_id INTEGER NOT NULL, match_on TEXT NOT NULL DEFAULT 'name', name_pattern TEXT, tag_key TEXT, tag_value TEXT, priority INTEGER DEFAULT 0, enabled INTEGER DEFAULT 1)`,
		`CREATE TABLE agent_group_assignments (agent_id TEXT PRIMARY KEY, group_id INTEGER NOT NULL, reason TEXT, forced_by TEXT, forced_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)`,
		`CREATE TABLE agents (agent_id TEXT PRIMARY KEY, node_name TEXT, state TEXT, needs_recompile INTEGER DEFAULT 0, effective_group_id INTEGER NULL, quarantined INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE agent_tags (agent_id TEXT, tag_key TEXT NOT NULL, tag_value TEXT NOT NULL, PRIMARY KEY (agent_id, tag_key, tag_value))`,
	}
	for _, s := range stmts {
		if _, err := database.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	return database
}

func insertAgent(t *testing.T, database *sql.DB, agentID, nodeName string) {
	t.Helper()
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name) VALUES (?, ?)`, agentID, nodeName); err != nil {
		t.Fatal(err)
	}
}

func TestNameMatchesRule(t *testing.T) {
	cases := []struct {
		name, pattern, node string
		want                bool
	}{
		{"case-insensitive prefix", "^SRV-PROD-", "srv-prod-01", true},
		{"no match", "^DB-", "srv-prod-01", false},
		{"empty pattern", "", "anything", false},
		{"invalid regex", "(", "anything", false},
	}
	for _, c := range cases {
		if got := nameMatchesRule(c.node, c.pattern); got != c.want {
			t.Errorf("nameMatchesRule(%q, %q) = %v, want %v", c.node, c.pattern, got, c.want)
		}
	}
}

func TestTagsMatchRule(t *testing.T) {
	tags := map[string][]string{"env": {"prod", "dev"}}
	if !tagsMatchRule(tags, "env", "prod") {
		t.Errorf("expected env=prod to match")
	}
	if tagsMatchRule(tags, "env", "staging") {
		t.Errorf("env=staging should not match")
	}
	if !tagsMatchRule(tags, "env", "") {
		t.Errorf("empty value should match any non-empty value")
	}
	if tagsMatchRule(tags, "", "prod") {
		t.Errorf("empty key should not match")
	}
}

// TestCreateGroupRule_RejectsNameRule locks R3: a rule based on the node name
// only (match_on=name) is rejected, because the node declares its own name at
// registration.
func TestCreateGroupRule_RejectsNameRule(t *testing.T) {
	database := setupGroupsDB(t)
	gid, _ := CreateGroup(database, "canary", "", 1)
	if _, err := CreateGroupRule(database, gid, "name", "^SRV-PROD-", "", "", 0, true); err == nil {
		t.Fatalf("expected a bare name rule to be rejected")
	}
}

// TestResolveAgentGroup_NameRule locks that a tag+name ("both") rule matches a
// node that carries the tag and whose name matches the regex.
func TestResolveAgentGroup_NameRule(t *testing.T) {
	database := setupGroupsDB(t)
	gid, err := CreateGroup(database, "canary", "", 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CreateGroupRule(database, gid, "both", "^SRV-PROD-", "env", "prod", 0, true); err != nil {
		t.Fatal(err)
	}
	insertAgent(t, database, "a1", "SRV-PROD-01")
	if err := SetAgentTag(database, "sqlite", "a1", "env", "prod"); err != nil {
		t.Fatal(err)
	}
	res, err := ResolveAgentGroup(database, "a1")
	if err != nil {
		t.Fatal(err)
	}
	if res == nil || res.ID != gid || res.Forced {
		t.Fatalf("expected resolved group %d (both rule), got %+v", gid, res)
	}
}

func TestResolveAgentGroup_TagRuleAndPriority(t *testing.T) {
	database := setupGroupsDB(t)
	canary, _ := CreateGroup(database, "canary", "", 1)
	pilot, _ := CreateGroup(database, "pilot", "", 2)
	// Higher-priority tag+name rule on canary (priority 0), lower-priority tag rule on pilot.
	if _, err := CreateGroupRule(database, canary, "both", "^SRV-", "env", "prod", 0, true); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateGroupRule(database, pilot, "tag", "", "env", "prod", 10, true); err != nil {
		t.Fatal(err)
	}
	insertAgent(t, database, "a1", "SRV-02")
	if err := SetAgentTag(database, "sqlite", "a1", "env", "prod"); err != nil {
		t.Fatal(err)
	}
	// The tag+name rule wins on priority.
	res, err := ResolveAgentGroup(database, "a1")
	if err != nil {
		t.Fatal(err)
	}
	if res == nil || res.ID != canary {
		t.Fatalf("expected canary (priority) but got %+v", res)
	}
}

func TestResolveAgentGroup_ForcePrecedence(t *testing.T) {
	database := setupGroupsDB(t)
	canary, _ := CreateGroup(database, "canary", "", 1)
	pilot, _ := CreateGroup(database, "pilot", "", 2)
	if _, err := CreateGroupRule(database, canary, "both", "^SRV-", "env", "prod", 0, true); err != nil {
		t.Fatal(err)
	}
	insertAgent(t, database, "a1", "SRV-01")
	if err := SetAgentTag(database, "sqlite", "a1", "env", "prod"); err != nil {
		t.Fatal(err)
	}
	if err := SetAgentGroup(database, "a1", pilot, "pinned", "admin"); err != nil {
		t.Fatal(err)
	}
	res, err := ResolveAgentGroup(database, "a1")
	if err != nil {
		t.Fatal(err)
	}
	if res == nil || res.ID != pilot || !res.Forced {
		t.Fatalf("expected forced pilot group, got %+v", res)
	}
	if err := ClearAgentGroup(database, "a1"); err != nil {
		t.Fatal(err)
	}
	res, err = ResolveAgentGroup(database, "a1")
	if err != nil {
		t.Fatal(err)
	}
	if res == nil || res.ID != canary || res.Forced {
		t.Fatalf("expected fallback to canary rule, got %+v", res)
	}
}

// TestResolveAgentGroup_PositionThenPriority locks the precedence: a group is
// chosen by its position first, then by the matching rule's priority. So a
// lower-position group wins even if its rule has a higher (less severe)
// priority number.
func TestResolveAgentGroup_PositionThenPriority(t *testing.T) {
	database := setupGroupsDB(t)
	// lot1 = position 1 (earlier ring), lot2 = position 2 (later ring).
	lot1, _ := CreateGroup(database, "lot 1", "", 1)
	lot2, _ := CreateGroup(database, "lot 2", "", 2)
	// lot1's rule has a LOWER precedence (priority 10), lot2's is stricter (0).
	if _, err := CreateGroupRule(database, lot1, "tag", "", "env", "prod", 10, true); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateGroupRule(database, lot2, "tag", "", "env", "prod", 0, true); err != nil {
		t.Fatal(err)
	}
	insertAgent(t, database, "a1", "websrv-01")
	if err := SetAgentTag(database, "sqlite", "a1", "env", "prod"); err != nil {
		t.Fatal(err)
	}
	// Position wins over the rule priority: the node goes to lot 1.
	res, err := ResolveAgentGroup(database, "a1")
	if err != nil {
		t.Fatal(err)
	}
	if res == nil || res.ID != lot1 {
		t.Fatalf("expected lot 1 (lower position) to win, got %+v", res)
	}
}

// TestListGroupMembers_SingleGroupInvariant locks the guarantee that a node is a
// member of exactly one group even when several groups carry overlapping rules
// (e.g. two lots both matching env=prod). Same effective resolution as
// ResolveAgentGroup: the first enabled rule by priority (then by id) wins.
func TestListGroupMembers_SingleGroupInvariant(t *testing.T) {
	database := setupGroupsDB(t)
	lot1, _ := CreateGroup(database, "prod - lot 1", "", 1)
	lot2, _ := CreateGroup(database, "prod - lot 2", "", 2)
	for _, gid := range []int64{lot1, lot2} {
		if _, err := CreateGroupRule(database, gid, "tag", "", "env", "prod", 0, true); err != nil {
			t.Fatal(err)
		}
	}
	insertAgent(t, database, "a1", "websrv-01")
	if err := SetAgentTag(database, "sqlite", "a1", "env", "prod"); err != nil {
		t.Fatal(err)
	}

	// The node resolves to a single effective group: the first rule wins (lot1).
	res, err := ResolveAgentGroup(database, "a1")
	if err != nil {
		t.Fatal(err)
	}
	if res == nil || res.ID != lot1 {
		t.Fatalf("expected node to resolve to lot 1 only, got %+v", res)
	}

	// It is listed only as a member of lot1, never of lot2.
	m1, err := ListGroupMembers(database, lot1)
	if err != nil {
		t.Fatal(err)
	}
	m2, err := ListGroupMembers(database, lot2)
	if err != nil {
		t.Fatal(err)
	}
	inLot1 := containsAgent(m1, "a1")
	inLot2 := containsAgent(m2, "a1")
	if !inLot1 {
		t.Errorf("expected a1 in lot 1 members, got %+v", m1)
	}
	if inLot2 {
		t.Errorf("a1 must not appear in lot 2 members, got %+v", m2)
	}

	// Counts match: lot1 has 1 member, lot2 has 0.
	if n, err := CountGroupMembers(database, lot1); err != nil || n != 1 {
		t.Errorf("CountGroupMembers(lot1) = %d, %v; want 1", n, err)
	}
	if n, err := CountGroupMembers(database, lot2); err != nil || n != 0 {
		t.Errorf("CountGroupMembers(lot2) = %d, %v; want 0", n, err)
	}
}

func containsAgent(members []schema.GroupAssignment, agentID string) bool {
	for _, m := range members {
		if m.AgentID == agentID {
			return true
		}
	}
	return false
}

// TestAgentConfigStatus locks the pending/ok/ko derivation used by the group
// member status and the "refresh config" summary.
func TestAgentConfigStatus(t *testing.T) {
	cases := []struct {
		needs int
		state string
		want  string
	}{
		{1, "", "pending"},
		{1, "ok", "pending"}, // recompile requested takes precedence
		{0, "success", "ok"},
		{0, "ok", "ok"},
		{0, "compliant", "ok"},
		{0, "failure", "ko"},
		{0, "pending_apply", "pending"},
		{0, "waiting_for_registration", "pending"},
		{0, "pending_reregistration", "pending"},
		{0, "", "pending"},
	}
	for _, c := range cases {
		if got := agentConfigStatus(c.needs, c.state); got != c.want {
			t.Errorf("agentConfigStatus(%d, %q) = %q, want %q", c.needs, c.state, got, c.want)
		}
	}
}

// TestListGroupMembers_StatusDerivesState verifies that each member carries the
// derived config status (pending/ok/ko) so the group page can display it.
func TestListGroupMembers_StatusDerivesState(t *testing.T) {
	database := setupGroupsDB(t)
	gid, _ := CreateGroup(database, "lot", "", 1)
	if _, err := CreateGroupRule(database, gid, "tag", "", "env", "prod", 0, true); err != nil {
		t.Fatal(err)
	}
	insertAgent(t, database, "ok-node", "ok-node")
	insertAgent(t, database, "ko-node", "ko-node")
	insertAgent(t, database, "pending-node", "pending-node")
	for _, a := range []string{"ok-node", "ko-node", "pending-node"} {
		if err := SetAgentTag(database, "sqlite", a, "env", "prod"); err != nil {
			t.Fatal(err)
		}
	}
	mustExecGroups(t, database, `UPDATE agents SET state = 'success' WHERE agent_id = 'ok-node'`)
	mustExecGroups(t, database, `UPDATE agents SET state = 'failure' WHERE agent_id = 'ko-node'`)
	mustExecGroups(t, database, `UPDATE agents SET state = 'pending_apply' WHERE agent_id = 'pending-node'`)

	members, err := ListGroupMembers(database, gid)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]string{}
	for _, m := range members {
		byID[m.AgentID] = m.Status
	}
	if byID["ok-node"] != "ok" {
		t.Errorf("ok-node status = %q, want ok", byID["ok-node"])
	}
	if byID["ko-node"] != "ko" {
		t.Errorf("ko-node status = %q, want ko", byID["ko-node"])
	}
	if byID["pending-node"] != "pending" {
		t.Errorf("pending-node status = %q, want pending", byID["pending-node"])
	}
}

func mustExecGroups(t *testing.T, database *sql.DB, query string, args ...interface{}) {
	t.Helper()
	if _, err := database.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

// TestOrphanedAgents verifies the built-in "Orphaned" group: a node whose
// effective group is nil (no matching rule, no forced assignment) is orphaned,
// while a node matched by a rule or pinned by a forced assignment is not.
func TestOrphanedAgents(t *testing.T) {
	database := setupGroupsDB(t)
	gid, _ := CreateGroup(database, "canary", "", 1)
	if _, err := CreateGroupRule(database, gid, "both", "^SRV-", "env", "prod", 0, true); err != nil {
		t.Fatal(err)
	}
	insertAgent(t, database, "a1", "SRV-01") // matched by rule -> not orphaned
	insertAgent(t, database, "a2", "db-01")  // tagged, no rule -> orphaned
	insertAgent(t, database, "a3", "SRV-02") // pinned -> not orphaned
	if err := SetAgentTag(database, "sqlite", "a1", "env", "prod"); err != nil {
		t.Fatal(err)
	}
	// a2 carries a tag that matches no rule: orphan (served last), NOT quarantine.
	if err := SetAgentTag(database, "sqlite", "a2", "env", "staging"); err != nil {
		t.Fatal(err)
	}
	if err := SetAgentGroup(database, "a3", gid, "pinned", "admin"); err != nil {
		t.Fatal(err)
	}

	orphaned, err := ListOrphanedAgentIDs(database)
	if err != nil {
		t.Fatal(err)
	}
	if len(orphaned) != 1 || orphaned[0] != "a2" {
		t.Fatalf("expected orphaned [a2], got %v", orphaned)
	}
	if n, err := CountOrphanedAgents(database); err != nil || n != 1 {
		t.Fatalf("CountOrphanedAgents = %d, %v; want 1", n, err)
	}

	members, err := ListOrphanedAgents(database)
	if err != nil {
		t.Fatal(err)
	}
	if len(members) != 1 || members[0].AgentID != "a2" || members[0].GroupName != OrphanedGroupName {
		t.Fatalf("expected orphaned member [a2] in group %q, got %+v", OrphanedGroupName, members)
	}
}

// TestListGroups_IncludesOrphaned verifies that ListGroups appends the built-in
// virtual "Orphaned" group last, with the correct member count of nodes that
// have no effective group. It is marked Orphaned=true and has id 0.
func TestListGroups_IncludesOrphaned(t *testing.T) {
	database := setupGroupsDB(t)
	gid, _ := CreateGroup(database, "canary", "", 1)
	if _, err := CreateGroupRule(database, gid, "both", "^SRV-", "env", "prod", 0, true); err != nil {
		t.Fatal(err)
	}
	insertAgent(t, database, "a1", "SRV-01") // in canary (tag+name)
	insertAgent(t, database, "a2", "db-01")  // tagged, no rule -> orphaned
	insertAgent(t, database, "a3", "db-02")  // tagged, no rule -> orphaned
	if err := SetAgentTag(database, "sqlite", "a1", "env", "prod"); err != nil {
		t.Fatal(err)
	}
	if err := SetAgentTag(database, "sqlite", "a2", "env", "staging"); err != nil {
		t.Fatal(err)
	}
	if err := SetAgentTag(database, "sqlite", "a3", "env", "staging"); err != nil {
		t.Fatal(err)
	}

	groups, err := ListGroups(database)
	if err != nil {
		t.Fatal(err)
	}
	// The last group is the virtual Quarantine group (no untagged node here).
	last := groups[len(groups)-1]
	if !last.Quarantine || last.Name != QuarantineGroupName || last.MemberCount != 0 {
		t.Fatalf("expected last group to be the virtual Quarantine group, got %+v", last)
	}
	orph := groups[len(groups)-2]
	if !orph.Orphaned || orph.ID != 0 || orph.Name != OrphanedGroupName || orph.MemberCount != 2 {
		t.Fatalf("expected second-to-last to be Orphaned with 2 members, got %+v", orph)
	}
	// The real group is still first and not marked orphaned.
	if groups[0].Orphaned || groups[0].Name != "canary" || groups[0].MemberCount != 1 {
		t.Fatalf("unexpected real group: %+v", groups[0])
	}
}
