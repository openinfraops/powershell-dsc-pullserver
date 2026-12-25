package store

import (
	"os"
	"sort"
	"strings"
	"testing"
)

// These tests lock the tags/rings stability contract (section 1.8 of
// FIXES-v2.0.0.md) so 2.x cannot drift. One contract test per row that is not
// already covered by groups_f31_test.go: resolution order, one-node-one-ring,
// tag value case-insensitivity, empty rule value, frozen gate defaults, and the
// additive-only public names (golden list in testdata/).

// TestContract_ResolutionOrder_ForcedRuleQuarantineOrphan verifies the resolution
// order: a forced assignment always wins, then the first enabled matching rule,
// then quarantine (no tag + switch on), then orphan (tagged, no rule).
func TestContract_ResolutionOrder_ForcedRuleQuarantineOrphan(t *testing.T) {
	database := setupRolloutDB(t)
	mustExecGroups(t, database, `UPDATE dsc_settings SET quarantine_enabled = 1 WHERE id = 1`)

	// ring-1 matches env=prod; ring-2 has no rule.
	mustExecGroups(t, database, `INSERT INTO deployment_groups (id, name, position) VALUES (1, 'ring-1', 1)`)
	mustExecGroups(t, database, `INSERT INTO deployment_groups (id, name, position) VALUES (2, 'ring-2', 2)`)
	mustExecGroups(t, database, `INSERT INTO group_rules (group_id, match_on, tag_key, tag_value, priority, enabled) VALUES (1, 'tag', 'env', 'prod', 1, 1)`)

	// A. Forced assignment wins over a matching rule.
	rolloutSeedAgent(t, database, "forced", "forced-node", "", "", "")
	mustExecGroups(t, database, `INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES ('forced', 'env', 'prod')`)
	mustExecGroups(t, database, `INSERT INTO agent_group_assignments (agent_id, group_id) VALUES ('forced', 2)`)
	g, q, err := resolveAgentMembership(database, "forced")
	if err != nil {
		t.Fatalf("forced: %v", err)
	}
	if q {
		t.Fatal("forced node must not be quarantined")
	}
	if g == nil || !g.Forced || g.Name != "ring-2" {
		t.Fatalf("forced node must land in ring-2 as a forced assignment, got %+v", g)
	}

	// B. First enabled matching rule wins when there is no forced assignment.
	rolloutSeedAgent(t, database, "rule", "rule-node", "", "", "")
	mustExecGroups(t, database, `INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES ('rule', 'env', 'prod')`)
	g, q, err = resolveAgentMembership(database, "rule")
	if err != nil {
		t.Fatalf("rule: %v", err)
	}
	if q {
		t.Fatal("rule-matched node must not be quarantined")
	}
	if g == nil || g.Forced || g.Name != "ring-1" {
		t.Fatalf("rule-matched node must land in ring-1, got %+v", g)
	}

	// C. No tag, no forced assignment, switch ON -> quarantined.
	rolloutSeedAgent(t, database, "quarantine", "quarantine-node", "", "", "")
	g, q, err = resolveAgentMembership(database, "quarantine")
	if err != nil {
		t.Fatalf("quarantine: %v", err)
	}
	if !q {
		t.Fatal("tagless node must be quarantined when the switch is ON")
	}
	if g != nil {
		t.Fatalf("quarantined node must resolve to no group, got %+v", g)
	}

	// D. Tagged but no rule matches -> orphan (served last, not quarantined).
	rolloutSeedAgent(t, database, "orphan", "orphan-node", "", "", "")
	mustExecGroups(t, database, `INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES ('orphan', 'env', 'dev')`)
	g, q, err = resolveAgentMembership(database, "orphan")
	if err != nil {
		t.Fatalf("orphan: %v", err)
	}
	if q {
		t.Fatal("tagged no-rule node must be orphan, not quarantined")
	}
	if g != nil {
		t.Fatalf("orphan node must resolve to no group, got %+v", g)
	}
}

// TestContract_OneNodeOneRing verifies that a node matching rules of several
// rings still lands in exactly ONE effective ring (the lowest position), even
// though it matches multiple rules.
func TestContract_OneNodeOneRing(t *testing.T) {
	database := setupRolloutDB(t)
	mustExecGroups(t, database, `INSERT INTO deployment_groups (id, name, position) VALUES (1, 'ring-a', 1)`)
	mustExecGroups(t, database, `INSERT INTO deployment_groups (id, name, position) VALUES (2, 'ring-b', 2)`)
	mustExecGroups(t, database, `INSERT INTO group_rules (group_id, match_on, tag_key, tag_value, priority, enabled) VALUES (1, 'tag', 'env', 'prod', 1, 1)`)
	mustExecGroups(t, database, `INSERT INTO group_rules (group_id, match_on, tag_key, tag_value, priority, enabled) VALUES (2, 'tag', 'env', 'prod', 1, 1)`)
	rolloutSeedAgent(t, database, "agent-1", "node-1", "", "", "")
	mustExecGroups(t, database, `INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES ('agent-1', 'env', 'prod')`)

	// Two rules match, so the overlap report sees two rings ...
	all, err := MatchingGroups(database, "node-1", map[string][]string{"env": {"prod"}})
	if err != nil {
		t.Fatalf("MatchingGroups: %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("expected 2 matched rings, got %d (%+v)", len(all), all)
	}
	// ... but the node resolves to exactly one effective ring (the lower position).
	resolved, err := ResolveAgentGroup(database, "agent-1")
	if err != nil {
		t.Fatalf("ResolveAgentGroup: %v", err)
	}
	if resolved == nil || resolved.Name != "ring-a" || resolved.Position != 1 {
		t.Fatalf("node must resolve to exactly one ring (ring-a), got %+v", resolved)
	}
}

// TestContract_TagValueCaseInsensitive verifies that rule values match tag values
// case-insensitively (the key lookup was already normalised by F31).
func TestContract_TagValueCaseInsensitive(t *testing.T) {
	database := setupRolloutDB(t)
	mustExecGroups(t, database, `INSERT INTO deployment_groups (id, name, position) VALUES (1, 'ring-1', 1)`)
	mustExecGroups(t, database, `INSERT INTO group_rules (group_id, match_on, tag_key, tag_value, priority, enabled) VALUES (1, 'tag', 'env', 'prod', 1, 1)`)

	for _, v := range []string{"prod", "PROD", "Prod", "pRoD"} {
		all, err := MatchingGroups(database, "node-1", map[string][]string{"env": {v}})
		if err != nil {
			t.Fatalf("MatchingGroups(%q): %v", v, err)
		}
		if len(all) != 1 || all[0].Name != "ring-1" {
			t.Fatalf("tag value %q should match rule env=prod, got %+v", v, all)
		}
	}
	// A different value must not match.
	all, err := MatchingGroups(database, "node-1", map[string][]string{"env": {"dev"}})
	if err != nil {
		t.Fatalf("MatchingGroups(dev): %v", err)
	}
	if len(all) != 0 {
		t.Fatalf("env=dev must not match rule env=prod, got %+v", all)
	}
}

// TestContract_EmptyRuleValueAnyNonEmptyValue verifies that an empty rule value
// matches any NON-EMPTY value under the key, and that an absent or empty tag does
// not match it.
func TestContract_EmptyRuleValueAnyNonEmptyValue(t *testing.T) {
	database := setupRolloutDB(t)
	mustExecGroups(t, database, `INSERT INTO deployment_groups (id, name, position) VALUES (1, 'ring-1', 1)`)
	// tag_value is empty: matches any non-empty value under the key.
	mustExecGroups(t, database, `INSERT INTO group_rules (group_id, match_on, tag_key, tag_value, priority, enabled) VALUES (1, 'tag', 'env', '', 1, 1)`)

	// Present, non-empty value -> matches.
	if all, _ := MatchingGroups(database, "node-1", map[string][]string{"env": {"prod"}}); len(all) != 1 {
		t.Fatalf("present non-empty value must match an empty rule value, got %+v", all)
	}
	// Absent tag -> does not match.
	if all, _ := MatchingGroups(database, "node-1", map[string][]string{}); len(all) != 0 {
		t.Fatalf("absent tag must not match an empty rule value, got %+v", all)
	}
	// Present but empty value -> does not match (rule wants a non-empty value).
	if all, _ := MatchingGroups(database, "node-1", map[string][]string{"env": {""}}); len(all) != 0 {
		t.Fatalf("empty tag value must not match an empty rule value, got %+v", all)
	}
}

// TestContract_GateDefaultsFrozen verifies that the gate defaults are exactly the
// documented values (section 1.8), so a later refactor cannot change them
// silently.
func TestContract_GateDefaultsFrozen(t *testing.T) {
	database := setupRolloutDB(t)
	mustExecGroups(t, database, `INSERT INTO deployment_groups (id, name, position) VALUES (1, 'ring-1', 1)`)
	p, err := GetRolloutPolicy(database, 1)
	if err != nil {
		t.Fatalf("GetRolloutPolicy: %v", err)
	}
	if !p.GateEnabled {
		t.Fatal("default gate_enabled must be true")
	}
	if p.PromotionMode != "automatic" {
		t.Fatalf("default promotion_mode must be automatic, got %q", p.PromotionMode)
	}
	if p.PromotionPercent != 100 {
		t.Fatalf("default promotion_percent must be 100, got %v", p.PromotionPercent)
	}
	if p.FailureTolerancePct != 10 {
		t.Fatalf("default failure_tolerance_percent must be 10, got %v", p.FailureTolerancePct)
	}
	if p.EmptyDependency != EmptyDependencyDefault {
		t.Fatalf("default empty_dependency must be %q (block), got %q", EmptyDependencyDefault, p.EmptyDependency)
	}
	if p.ObservationMinutes != 0 {
		t.Fatalf("default observation_minutes must be 0, got %d", p.ObservationMinutes)
	}
}

// TestContract_PublicNamesAdditiveOnly verifies that the frozen public names
// (gate states, gate event actions and empty-dependency values) exactly match the
// golden list in testdata/. A removal, a rename, or an unlisted addition fails
// the test: the golden list is the source of truth and must be updated in the
// same commit as any deliberate change.
func TestContract_PublicNamesAdditiveOnly(t *testing.T) {
	raw, err := os.ReadFile("testdata/contract_public_names.txt")
	if err != nil {
		t.Fatalf("read golden list: %v", err)
	}
	sections := parsePublicNameSections(string(raw))

	assertGoldenSet(t, "gate_states", sections["gate_states"], []string{
		GateStateOpen, GateStateClosed, GateStateForcedOpen, GateStateFrozen,
		GateStateManualWait, GateStateError, GateStatePaused,
	})
	assertGoldenSet(t, "gate_events", sections["gate_events"], []string{
		GateEventOpen, GateEventClosed, GateEventForceOpen, GateEventFreeze,
		GateEventAutoFrozen, GateEventManualOpen, GateEventUnfreeze,
	})
	assertGoldenSet(t, "empty_dependency", sections["empty_dependency"], []string{
		EmptyDependencyDefault, EmptyDependencyOpen,
	})
}

// parsePublicNameSections parses the golden list: "[category]" headings followed
// by one name per line. Comment (#) and blank lines are ignored.
func parsePublicNameSections(raw string) map[string][]string {
	sections := map[string][]string{}
	var current string
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			current = strings.TrimSuffix(strings.TrimPrefix(trimmed, "["), "]")
			continue
		}
		if current != "" {
			sections[current] = append(sections[current], normalizedName(trimmed))
		}
	}
	return sections
}

// assertGoldenSet asserts that the golden list for a category is exactly the set
// of expected names, so any removal, rename or unlisted addition fails.
func assertGoldenSet(t *testing.T, category string, golden, expected []string) {
	t.Helper()
	norm := func(in []string) []string {
		out := make([]string, 0, len(in))
		for _, s := range in {
			out = append(out, normalizedName(s))
		}
		sort.Strings(out)
		return out
	}
	g := norm(golden)
	e := norm(expected)
	if len(g) != len(e) {
		t.Fatalf("golden list %q has %d names, code has %d:\n golden=%v\n code=%v", category, len(g), len(e), g, e)
	}
	for i := range g {
		if g[i] != e[i] {
			t.Fatalf("golden list %q differs at %d: golden=%q code=%q", category, i, g[i], e[i])
		}
	}
}

func normalizedName(s string) string { return strings.TrimSpace(s) }
