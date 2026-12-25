package store

import (
	"testing"
)

// TestMatchingGroups_PriorityOrder verifies the SEC2/F31 matching priority: a
// node whose tags match rules of two rings resolves to the one with the lower
// group position, then rule priority, then rule id — whatever the dependency
// graph says. MatchingGroups returns ALL matched groups in that order, so the
// first element is the resolved ring.
func TestMatchingGroups_PriorityOrder(t *testing.T) {
	database := setupGroupsDB(t)
	// ring-2 (position 2) is declared before ring-1 (position 1): the resolved
	// ring must be the one with the lower position regardless of declaration order.
	mustExecGroups(t, database, `INSERT INTO deployment_groups (id, name, position) VALUES (1, 'ring-b', 2)`)
	mustExecGroups(t, database, `INSERT INTO deployment_groups (id, name, position) VALUES (2, 'ring-a', 1)`)
	// Both rings match env=prod.
	mustExecGroups(t, database, `INSERT INTO group_rules (group_id, match_on, tag_key, tag_value, priority, enabled) VALUES (1, 'tag', 'env', 'prod', 1, 1)`)
	mustExecGroups(t, database, `INSERT INTO group_rules (group_id, match_on, tag_key, tag_value, priority, enabled) VALUES (2, 'tag', 'env', 'prod', 1, 1)`)

	tags := map[string][]string{"env": {"prod"}}
	all, err := MatchingGroups(database, "node-1", tags)
	if err != nil {
		t.Fatalf("MatchingGroups: %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("expected 2 matched groups, got %d (%+v)", len(all), all)
	}
	// Lower position wins.
	if all[0].Name != "ring-a" || all[0].Position != 1 {
		t.Fatalf("expected resolved ring to be ring-a (position 1), got %+v", all[0])
	}
	if all[1].Name != "ring-b" || all[1].Position != 2 {
		t.Fatalf("expected second matched ring to be ring-b (position 2), got %+v", all[1])
	}
	// ruleMatchingGroup returns the first element.
	g, err := ruleMatchingGroup(database, "node-1", tags)
	if err != nil {
		t.Fatalf("ruleMatchingGroup: %v", err)
	}
	if g == nil || g.Name != "ring-a" {
		t.Fatalf("ruleMatchingGroup must resolve to ring-a, got %+v", g)
	}
}

// TestMatchingGroups_SamePositionPriorityThenID locks the tie-break at equal
// position: rule priority (lower first), then rule id (lower first).
func TestMatchingGroups_SamePositionPriorityThenID(t *testing.T) {
	database := setupGroupsDB(t)
	mustExecGroups(t, database, `INSERT INTO deployment_groups (id, name, position) VALUES (1, 'ring-x', 1)`)
	mustExecGroups(t, database, `INSERT INTO deployment_groups (id, name, position) VALUES (2, 'ring-y', 1)`)
	// Same position; ring-x has the higher priority (worse), ring-y the lower.
	mustExecGroups(t, database, `INSERT INTO group_rules (group_id, match_on, tag_key, tag_value, priority, enabled) VALUES (1, 'tag', 'env', 'prod', 5, 1)`)
	mustExecGroups(t, database, `INSERT INTO group_rules (group_id, match_on, tag_key, tag_value, priority, enabled) VALUES (2, 'tag', 'env', 'prod', 1, 1)`)

	tags := map[string][]string{"env": {"prod"}}
	all, err := MatchingGroups(database, "node-1", tags)
	if err != nil {
		t.Fatalf("MatchingGroups: %v", err)
	}
	if all[0].Name != "ring-y" {
		t.Fatalf("expected ring-y to win at equal position via lower priority, got %+v", all[0])
	}
}

// TestMatchingGroups_CaseInsensitiveTagKeys locks the SEC2/F31 rule that a tag
// key `Env` and `env` match the same rule: the key lookup normalises case.
func TestMatchingGroups_CaseInsensitiveTagKeys(t *testing.T) {
	database := setupGroupsDB(t)
	mustExecGroups(t, database, `INSERT INTO deployment_groups (id, name, position) VALUES (1, 'ring-1', 1)`)
	// The rule is declared with a capitalised key.
	mustExecGroups(t, database, `INSERT INTO group_rules (group_id, match_on, tag_key, tag_value, priority, enabled) VALUES (1, 'tag', 'Env', 'prod', 1, 1)`)

	// The node carries the tag lower-cased.
	tags := map[string][]string{"env": {"prod"}}
	all, err := MatchingGroups(database, "node-1", tags)
	if err != nil {
		t.Fatalf("MatchingGroups: %v", err)
	}
	if len(all) != 1 || all[0].Name != "ring-1" {
		t.Fatalf("expected the capitalised rule key to match a lower-cased tag, got %+v", all)
	}
	// And the reverse: rule lower-cased, tag capitalised.
	mustExecGroups(t, database, `DELETE FROM group_rules`)
	mustExecGroups(t, database, `INSERT INTO group_rules (group_id, match_on, tag_key, tag_value, priority, enabled) VALUES (1, 'tag', 'env', 'prod', 1, 1)`)
	tags2 := map[string][]string{"Env": {"prod"}}
	all2, err := MatchingGroups(database, "node-1", tags2)
	if err != nil {
		t.Fatalf("MatchingGroups: %v", err)
	}
	if len(all2) != 1 {
		t.Fatalf("expected the lower-cased rule key to match a capitalised tag, got %+v", all2)
	}
}
