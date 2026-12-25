package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

// setupRolloutDB creates an in-memory SQLite database with the full production
// schema applied via the migration runner (the single source of truth), so the
// progressive-rollout tables/columns exist as on any real install.
func setupRolloutDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", uniqueMemoryDBDSN(t))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	database.SetMaxOpenConns(1)
	t.Cleanup(func() { database.Close() })
	if err := Migrate(database, "sqlite"); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return database
}

func setRolloutMaster(t *testing.T, database *sql.DB, on bool) {
	t.Helper()
	v := 0
	if on {
		v = 1
	}
	if _, err := database.Exec(`UPDATE dsc_settings SET group_deployment_enabled = ? WHERE id = 1`, v); err != nil {
		t.Fatalf("set master: %v", err)
	}
}

func seedConfig(t *testing.T, database *sql.DB, name, content string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(content))
	checksum := strings.ToUpper(hex.EncodeToString(sum[:]))
	// Replace any prior row with the same name so the "current" MOF for a config
	// always reflects the latest content (currentChecksumForConfig reads by name).
	if _, err := database.Exec(`DELETE FROM configuration_model WHERE name = ?`, name); err != nil {
		t.Fatalf("clear config %s: %v", name, err)
	}
	if _, err := database.Exec(`INSERT INTO configuration_model (name, uploaded_by, mof_file) VALUES (?, 'test', ?)`, name, []byte(content)); err != nil {
		t.Fatalf("seed config %s: %v", name, err)
	}
	return checksum
}

func seedGroup(t *testing.T, database *sql.DB, id int64, name string) {
	t.Helper()
	if _, err := database.Exec(`INSERT INTO deployment_groups (id, name, position) VALUES (?, ?, ?)`, id, name, int(id)); err != nil {
		t.Fatalf("seed group %s: %v", name, err)
	}
}

func rolloutSeedAgent(t *testing.T, database *sql.DB, agentID, nodeName, configName, appliedChecksum, state string) {
	t.Helper()
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, state, needs_recompile) VALUES (?, ?, ?, 0)`, agentID, nodeName, state); err != nil {
		t.Fatalf("seed agent %s: %v", agentID, err)
	}
	if configName != "" {
		if _, err := database.Exec(`INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`, agentID, configName); err != nil {
			t.Fatalf("seed agent config %s: %v", agentID, err)
		}
	}
	if appliedChecksum != "" {
		if _, err := database.Exec(`UPDATE agents SET applied_config_checksum = ? WHERE agent_id = ?`, appliedChecksum, agentID); err != nil {
			t.Fatalf("seed applied %s: %v", agentID, err)
		}
	}
}

func assignAgent(t *testing.T, database *sql.DB, agentID string, groupID int64) {
	t.Helper()
	if _, err := database.Exec(`INSERT INTO agent_group_assignments (agent_id, group_id) VALUES (?, ?)`, agentID, groupID); err != nil {
		t.Fatalf("assign %s -> %d: %v", agentID, groupID, err)
	}
	// Populate the cached effective group too, mirroring the monitor's
	// refreshMembershipCache, so the aggregated progress query (which resolves
	// membership from effective_group_id) sees the member.
	if _, err := database.Exec(`UPDATE agents SET effective_group_id = ? WHERE agent_id = ?`, groupID, agentID); err != nil {
		t.Fatalf("set effective_group for %s: %v", agentID, err)
	}
}

func TestEvaluateGate_MasterOffAlwaysOpen(t *testing.T) {
	database := setupRolloutDB(t)
	seedGroup(t, database, 1, "A")
	seedGroup(t, database, 2, "B")
	if err := AddGroupDependency(database, 2, 1); err != nil {
		t.Fatalf("dep: %v", err)
	}
	// Master switch off (default): even with the dependency unmet, the gate is open.
	dec, err := EvaluateGate(database, "a1")
	if err != nil {
		t.Fatalf("EvaluateGate: %v", err)
	}
	if dec.Blocked {
		t.Fatalf("expected gate open with master off, got blocked: %s", dec.Reason)
	}
}

func TestEvaluateGate_BlockedByDependency(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	seedGroup(t, database, 2, "B")
	seedConfig(t, database, "cfg", "mof-content")
	// A has a node that applied the config but did not report Success yet.
	ck := seedConfig(t, database, "cfg", "mof-content")
	rolloutSeedAgent(t, database, "a1", "NODE-A", "cfg", ck, "Failure")
	assignAgent(t, database, "a1", 1)
	rolloutSeedAgent(t, database, "b1", "NODE-B", "cfg", "", "")
	assignAgent(t, database, "b1", 2)
	if err := AddGroupDependency(database, 2, 1); err != nil {
		t.Fatalf("dep: %v", err)
	}
	dec, err := EvaluateGate(database, "b1")
	if err != nil {
		t.Fatalf("EvaluateGate: %v", err)
	}
	if !dec.Blocked {
		t.Fatalf("expected gate blocked by dependency, got open")
	}
	if dec.State != GateStateClosed {
		t.Fatalf("expected state closed, got %s", dec.State)
	}
}

func TestEvaluateGroupGate_ValidatedVsApplied(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	ck := seedConfig(t, database, "cfg", "mof-content")
	// Applied but not Success: counts as applied, not validated.
	rolloutSeedAgent(t, database, "a1", "NODE-A", "cfg", ck, "Failure")
	assignAgent(t, database, "a1", 1)

	progress, err := computeGroupProgress(database, 1)
	if err != nil {
		t.Fatalf("computeGroupProgress: %v", err)
	}
	if progress.Total != 1 || progress.Applied != 1 || progress.Validated != 0 {
		t.Fatalf("expected applied=1 validated=0 total=1, got %+v", progress)
	}
}

func TestEvaluateGate_PromotionPercentOpensDependent(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	seedGroup(t, database, 2, "B")
	ck := seedConfig(t, database, "cfg", "mof-content")
	// Two nodes in A, one validated (50%) and one pending.
	rolloutSeedAgent(t, database, "a1", "NODE-A1", "cfg", ck, "Success")
	assignAgent(t, database, "a1", 1)
	rolloutSeedAgent(t, database, "a2", "NODE-A2", "cfg", "", "")
	assignAgent(t, database, "a2", 1)
	rolloutSeedAgent(t, database, "b1", "NODE-B", "cfg", "", "")
	assignAgent(t, database, "b1", 2)
	if err := AddGroupDependency(database, 2, 1); err != nil {
		t.Fatalf("dep: %v", err)
	}
	// promotion_percent 50: 1/2 validated == 50% -> gate open.
	if err := SaveRolloutPolicy(database, "sqlite", RolloutPolicy{GroupID: 2, GateEnabled: true, PromotionMode: "automatic", PromotionPercent: 50, FailureTolerancePct: 10}); err != nil {
		t.Fatalf("policy: %v", err)
	}
	dec, err := EvaluateGate(database, "b1")
	if err != nil {
		t.Fatalf("EvaluateGate: %v", err)
	}
	if dec.Blocked {
		t.Fatalf("expected gate open at 50%% promotion, got blocked: %s", dec.Reason)
	}
	// Now raise to 100%: still only 50% validated -> blocked.
	if err := SaveRolloutPolicy(database, "sqlite", RolloutPolicy{GroupID: 2, GateEnabled: true, PromotionMode: "automatic", PromotionPercent: 100, FailureTolerancePct: 10}); err != nil {
		t.Fatalf("policy: %v", err)
	}
	dec, err = EvaluateGate(database, "b1")
	if err != nil {
		t.Fatalf("EvaluateGate: %v", err)
	}
	if !dec.Blocked {
		t.Fatalf("expected gate blocked at 100%% promotion with only 50%% validated")
	}
}

func TestEvaluateGate_AutoFreeze(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	ck := seedConfig(t, database, "cfg", "mof-content")
	// 2 nodes, both failed -> 100% failure ratio > 10% tolerance.
	rolloutSeedAgent(t, database, "a1", "NODE-A1", "cfg", ck, "Failure")
	assignAgent(t, database, "a1", 1)
	rolloutSeedAgent(t, database, "a2", "NODE-A2", "cfg", ck, "Failure")
	assignAgent(t, database, "a2", 1)
	dec, err := EvaluateGate(database, "a1")
	if err != nil {
		t.Fatalf("EvaluateGate: %v", err)
	}
	if !dec.Blocked || dec.State != GateStateFrozen {
		t.Fatalf("expected auto-freeze, got blocked=%v state=%s (%s)", dec.Blocked, dec.State, dec.Reason)
	}
}

func TestEvaluateGate_MasterOnNoGroup_OrphanLast(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	seedGroup(t, database, 2, "B")
	ck := seedConfig(t, database, "cfg", "mof-content")
	rolloutSeedAgent(t, database, "a1", "NODE-A", "cfg", ck, "Success")
	assignAgent(t, database, "a1", 1)
	// Orphan node with no group.
	rolloutSeedAgent(t, database, "o1", "NODE-O", "cfg", "", "")
	// A is not open (no dependency, automatic, but A has no gated config open...
	// A's gate: it has one validated node, no deps, automatic => open.
	dec, err := EvaluateGate(database, "o1")
	if err != nil {
		t.Fatalf("EvaluateGate: %v", err)
	}
	if dec.Blocked {
		t.Fatalf("expected orphan gate open once A is open, got blocked: %s", dec.Reason)
	}
}

func TestEvaluateGate_OrphanBlockedByClosedRing(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	seedGroup(t, database, 2, "B")
	seedConfig(t, database, "cfg", "mof-content")
	rolloutSeedAgent(t, database, "a1", "NODE-A", "cfg", "", "")
	assignAgent(t, database, "a1", 1)
	// B depends on A which is not validated => B blocked.
	if err := AddGroupDependency(database, 2, 1); err != nil {
		t.Fatalf("dep: %v", err)
	}
	rolloutSeedAgent(t, database, "b1", "NODE-B", "cfg", "", "")
	assignAgent(t, database, "b1", 2)
	rolloutSeedAgent(t, database, "o1", "NODE-O", "cfg", "", "")
	dec, err := EvaluateGate(database, "o1")
	if err != nil {
		t.Fatalf("EvaluateGate: %v", err)
	}
	if !dec.Blocked {
		t.Fatalf("expected orphan blocked while B closed, got open")
	}
}

func TestAddGroupDependency_RejectsCycle(t *testing.T) {
	database := setupRolloutDB(t)
	seedGroup(t, database, 1, "A")
	seedGroup(t, database, 2, "B")
	seedGroup(t, database, 3, "C")
	if err := AddGroupDependency(database, 2, 1); err != nil {
		t.Fatalf("dep 2->1: %v", err)
	}
	if err := AddGroupDependency(database, 3, 2); err != nil {
		t.Fatalf("dep 3->2: %v", err)
	}
	// 1 -> 3 would complete the cycle 1->2->3->1? Actually we add 1 depends_on 3:
	// 1->3->2->1 is a cycle.
	if err := AddGroupDependency(database, 1, 3); err == nil {
		t.Fatalf("expected cycle rejection, got nil")
	}
	// Self-dependency rejected.
	if err := AddGroupDependency(database, 1, 1); err == nil {
		t.Fatalf("expected self-dependency rejection, got nil")
	}
}

func TestForceGroupGateOpen_RequiresReason(t *testing.T) {
	database := setupRolloutDB(t)
	seedGroup(t, database, 1, "A")
	if err := ForceGroupGateOpen(database, "sqlite", 1, "admin@example.com", ""); err == nil {
		t.Fatalf("expected error on empty reason, got nil")
	}
}

func TestForceGroupGateOpen_VersionScoped(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	seedGroup(t, database, 2, "B")
	seedConfig(t, database, "cfg", "mof-content-v1")
	// A's node did not validate: B depends on A => B is blocked by default.
	rolloutSeedAgent(t, database, "a1", "NODE-A", "cfg", "", "")
	assignAgent(t, database, "a1", 1)
	// B has a node bound to the same config, so its group version tracks cfg.
	rolloutSeedAgent(t, database, "b1", "NODE-B", "cfg", "", "")
	assignAgent(t, database, "b1", 2)
	if err := AddGroupDependency(database, 2, 1); err != nil {
		t.Fatalf("dep: %v", err)
	}
	// Default: B blocked by unmet dependency A (A validated 0%).
	dec, err := evaluateGroupGate(database, 2, "B")
	if err != nil {
		t.Fatalf("evaluateGroupGate: %v", err)
	}
	if !dec.Blocked {
		t.Fatalf("expected B blocked by dependency before force")
	}
	// Force opens B for the current version.
	if err := ForceGroupGateOpen(database, "sqlite", 2, "admin@example.com", "expedite rollout"); err != nil {
		t.Fatalf("force: %v", err)
	}
	dec, err = evaluateGroupGate(database, 2, "B")
	if err != nil {
		t.Fatalf("evaluateGroupGate: %v", err)
	}
	if dec.Blocked || dec.State != GateStateForcedOpen {
		t.Fatalf("expected forced-open gate, got blocked=%v state=%s", dec.Blocked, dec.State)
	}
	// Change the MOF: the group version changes, so the version-scoped force no
	// longer applies and the gate re-evaluates to blocked (A still unvalidated).
	seedConfig(t, database, "cfg", "mof-content-v2")
	dec, err = evaluateGroupGate(database, 2, "B")
	if err != nil {
		t.Fatalf("evaluateGroupGate: %v", err)
	}
	if dec.State == GateStateForcedOpen {
		t.Fatalf("expected force to be version-scoped and lapse after config change")
	}
	if !dec.Blocked {
		t.Fatalf("expected B blocked again after force lapsed")
	}
}

func TestForceGroupGateOpen_AuditsAndHistorizes(t *testing.T) {
	database := setupRolloutDB(t)
	seedGroup(t, database, 1, "A")
	if err := ForceGroupGateOpen(database, "sqlite", 1, "admin@example.com", "justification"); err != nil {
		t.Fatalf("force: %v", err)
	}
	events, err := ListGroupGateEvents(database, 1, 0)
	if err != nil {
		t.Fatalf("ListGroupGateEvents: %v", err)
	}
	if len(events) != 1 || events[0].Action != GateEventForceOpen || events[0].Actor != "admin@example.com" {
		t.Fatalf("expected one force_open event by admin, got %+v", events)
	}
}

func TestFreezeGroupGate_RequiresReason(t *testing.T) {
	database := setupRolloutDB(t)
	seedGroup(t, database, 1, "A")
	if err := FreezeGroupGate(database, "sqlite", 1, "admin@example.com", ""); err == nil {
		t.Fatalf("expected error on empty reason, got nil")
	}
}

func TestFreezeGroupGate_ThenUnfreeze(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	if err := FreezeGroupGate(database, "sqlite", 1, "admin@example.com", "rollback"); err != nil {
		t.Fatalf("freeze: %v", err)
	}
	dec, err := evaluateGroupGate(database, 1, "A")
	if err != nil {
		t.Fatalf("evaluateGroupGate: %v", err)
	}
	if dec.State != GateStateFrozen {
		t.Fatalf("expected frozen, got %s", dec.State)
	}
	if err := UnfreezeGroupGate(database, "sqlite", 1, "admin@example.com", "resume"); err != nil {
		t.Fatalf("unfreeze: %v", err)
	}
	dec, err = evaluateGroupGate(database, 1, "A")
	if err != nil {
		t.Fatalf("evaluateGroupGate: %v", err)
	}
	if dec.State == GateStateFrozen {
		t.Fatalf("expected unfrozen, still frozen")
	}
}

func TestReportChecksum(t *testing.T) {
	sd := []string{
		`{"CurrentChecksum":"ABC123","ResourcesInDesiredState":[]}`,
	}
	if got := ReportChecksum(sd); got != "ABC123" {
		t.Fatalf("expected ABC123, got %q", got)
	}
	if got := ReportChecksum([]string{`{"foo":"bar"}`}); got != "" {
		t.Fatalf("expected empty, got %q", got)
	}
}

// assertGateError asserts a decision is fail-closed with the dedicated error
// state: a safety gate must never open on an evaluation error.
func assertGateError(t *testing.T, dec GateDecision) {
	t.Helper()
	if !dec.Blocked {
		t.Fatalf("expected a fail-closed (blocked) decision, got open: %s", dec.Reason)
	}
	if dec.State != GateStateError {
		t.Fatalf("expected gate state %q, got %q (reason: %s)", GateStateError, dec.State, dec.Reason)
	}
	if dec.Reason == "" {
		t.Fatalf("expected a reason on the error decision")
	}
}

// TestEvaluateGate_FailsClosedOnClosedDatabase forces a database error (closed
// pool) and asserts the gate is blocked in the error state, not opened.
func TestEvaluateGate_FailsClosedOnClosedDatabase(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	assignAgent(t, database, "a1", 1)
	database.Close()

	dec, err := EvaluateGate(database, "a1")
	if err != nil {
		t.Fatalf("EvaluateGate should not surface the error as a Go error: %v", err)
	}
	assertGateError(t, dec)
}

// TestEvaluateGate_FailsClosedOnPolicyError drops the rollout policy table so
// GetRolloutPolicy fails, and asserts the gate is blocked (not open).
func TestEvaluateGate_FailsClosedOnPolicyError(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	assignAgent(t, database, "a1", 1)
	if _, err := database.Exec(`DROP TABLE group_rollout_policy`); err != nil {
		t.Fatalf("drop policy table: %v", err)
	}

	dec, err := EvaluateGate(database, "a1")
	if err != nil {
		t.Fatalf("EvaluateGate: %v", err)
	}
	assertGateError(t, dec)
}

// TestEvaluateGate_FailsClosedOnProgressError drops the agents table so
// computeGroupProgress (used both for a ring's own auto-freeze and for its
// dependencies) fails. The upstream ring must be blocked, not opened: on an
// evaluation error the dependency must not be treated as satisfied.
func TestEvaluateGate_FailsClosedOnProgressError(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A")
	seedGroup(t, database, 2, "B")
	seedConfig(t, database, "cfg", "mof-content")
	assignAgent(t, database, "b1", 2)
	if err := AddGroupDependency(database, 2, 1); err != nil {
		t.Fatalf("dep: %v", err)
	}
	// B (current) has no member (Total=0, no error); A (the dependency) has a
	// member whose agents row is gone, forcing A's progress to fail. Dropping
	// agents makes B's own progress also fail on the dependency path — either
	// way the gate must be blocked, not treated as "dependency satisfied".
	if _, err := database.Exec(`DROP TABLE agents`); err != nil {
		t.Fatalf("drop agents table: %v", err)
	}

	dec, err := EvaluateGate(database, "b1")
	if err != nil {
		t.Fatalf("EvaluateGate: %v", err)
	}
	assertGateError(t, dec)
}

// TestEvaluateGate_FailsClosedOnResolveError forces ResolveAgentGroup to fail
// (drop the group/assignment tables) and asserts a blocked, error decision.
func TestEvaluateGate_FailsClosedOnResolveError(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	if _, err := database.Exec(`DROP TABLE agent_group_assignments`); err != nil {
		t.Fatalf("drop assignments: %v", err)
	}
	if _, err := database.Exec(`DROP TABLE group_rules`); err != nil {
		t.Fatalf("drop rules: %v", err)
	}

	// With no assignment/rule tables, ResolveAgentGroup fails (not "no effective
	// group") and must be treated as an evaluation error, not as an orphan.
	dec, err := EvaluateGate(database, "a1")
	if err != nil {
		t.Fatalf("EvaluateGate: %v", err)
	}
	assertGateError(t, dec)
}

// TestRolloutEnabled_ClosedDBFailsClosed asserts the master-switch read does not
// conflate a real database error with "feature off".
func TestRolloutEnabled_ClosedDBFailsClosed(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	database.Close()

	enabled, err := rolloutEnabled(database)
	if err == nil {
		t.Fatalf("expected a real error from a closed database, got nil (enabled=%v)", enabled)
	}
}

// TestCountAgentsMatchingGroupRule verifies the helper used to warn when a rule
// matches no node (which would leave the ring empty and block downstream rings).
func TestCountAgentsMatchingGroupRule(t *testing.T) {
	database := setupRolloutDB(t)
	rolloutSeedAgent(t, database, "a1", "WEB-01", "", "", "")
	rolloutSeedAgent(t, database, "a2", "WEB-02", "", "", "")
	rolloutSeedAgent(t, database, "a3", "DB-01", "", "", "")
	for _, a := range []string{"a1", "a2", "a3"} {
		if err := SetAgentTag(database, "sqlite", a, "env", "prod"); err != nil {
			t.Fatal(err)
		}
	}

	n, err := CountAgentsMatchingGroupRule(database, "both", "^WEB-", "env", "prod")
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 2 {
		t.Fatalf("expected 2 matches, got %d", n)
	}
	n, err = CountAgentsMatchingGroupRule(database, "both", "^NOPE-", "env", "prod")
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 0 {
		t.Fatalf("expected 0 matches for a rule that matches nothing, got %d", n)
	}
}

// TestEvaluateGate_EmptyUpstreamRingBlocksByDefault is the R2 regression test:
// an upstream ring with NO active member must NOT be silently treated as
// satisfied. The dependent ring is blocked (default empty_dependency=block).
func TestEvaluateGate_EmptyUpstreamRingBlocksByDefault(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A") // upstream, empty: no member
	seedGroup(t, database, 2, "B") // downstream
	if err := AddGroupDependency(database, 2, 1); err != nil {
		t.Fatalf("dep 2->1: %v", err)
	}
	seedConfig(t, database, "cfg", "mof-content")
	ck := seedConfig(t, database, "cfg", "mof-content")
	// B has a member that is fully validated; B is otherwise eligible.
	rolloutSeedAgent(t, database, "b1", "NODE-B", "cfg", ck, "Success")
	assignAgent(t, database, "b1", 2)

	dec, err := EvaluateGate(database, "b1")
	if err != nil {
		t.Fatalf("EvaluateGate: %v", err)
	}
	if !dec.Blocked {
		t.Fatalf("expected B blocked by the empty upstream ring A, got open: %s", dec.Reason)
	}
	if strings.Contains(dec.Reason, "empty") != true {
		t.Fatalf("expected a reason about the empty ring, got %q", dec.Reason)
	}
}

// TestEvaluateGate_EmptyUpstreamRingOpensWhenConfigured verifies the explicit
// opt-out: empty_dependency=open treats an empty upstream ring as satisfied.
func TestEvaluateGate_EmptyUpstreamRingOpensWhenConfigured(t *testing.T) {
	database := setupRolloutDB(t)
	setRolloutMaster(t, database, true)
	seedGroup(t, database, 1, "A") // upstream, empty
	seedGroup(t, database, 2, "B") // downstream
	if err := AddGroupDependency(database, 2, 1); err != nil {
		t.Fatalf("dep 2->1: %v", err)
	}
	if err := SaveRolloutPolicy(database, "sqlite", RolloutPolicy{GroupID: 2, GateEnabled: true, PromotionMode: "automatic", PromotionPercent: 100, EmptyDependency: EmptyDependencyOpen}); err != nil {
		t.Fatalf("save policy: %v", err)
	}
	seedConfig(t, database, "cfg", "mof-content")
	ck := seedConfig(t, database, "cfg", "mof-content")
	rolloutSeedAgent(t, database, "b1", "NODE-B", "cfg", ck, "Success")
	assignAgent(t, database, "b1", 2)

	dec, err := EvaluateGate(database, "b1")
	if err != nil {
		t.Fatalf("EvaluateGate: %v", err)
	}
	if dec.Blocked {
		t.Fatalf("expected B open with empty_dependency=open, got blocked: %s", dec.Reason)
	}
}

// TestRolloutPolicy_EmptyDependencyRoundtrip verifies the empty_dependency
// policy field persists, defaults to "block" when absent, and normalizes an
// invalid value back to "block".
func TestRolloutPolicy_EmptyDependencyRoundtrip(t *testing.T) {
	database := setupRolloutDB(t)
	seedGroup(t, database, 1, "A")
	seedGroup(t, database, 2, "B")

	// No row yet: default is "block".
	p, err := GetRolloutPolicy(database, 1)
	if err != nil {
		t.Fatalf("get default: %v", err)
	}
	if p.EmptyDependency != EmptyDependencyDefault {
		t.Fatalf("expected default %q, got %q", EmptyDependencyDefault, p.EmptyDependency)
	}

	// Persist "open".
	if err := SaveRolloutPolicy(database, "sqlite", RolloutPolicy{GroupID: 1, GateEnabled: true, PromotionMode: "automatic", PromotionPercent: 100, EmptyDependency: EmptyDependencyOpen}); err != nil {
		t.Fatalf("save: %v", err)
	}
	p, _ = GetRolloutPolicy(database, 1)
	if p.EmptyDependency != EmptyDependencyOpen {
		t.Fatalf("expected %q, got %q", EmptyDependencyOpen, p.EmptyDependency)
	}

	// An invalid value is normalized to the safe default.
	if err := SaveRolloutPolicy(database, "sqlite", RolloutPolicy{GroupID: 1, GateEnabled: true, PromotionMode: "automatic", PromotionPercent: 100, EmptyDependency: "bogus"}); err != nil {
		t.Fatalf("save invalid: %v", err)
	}
	p, _ = GetRolloutPolicy(database, 1)
	if p.EmptyDependency != EmptyDependencyDefault {
		t.Fatalf("expected invalid to normalize to %q, got %q", EmptyDependencyDefault, p.EmptyDependency)
	}
}

// TestRolloutPolicy_GateEnabledRoundtrip verifies that gate_enabled survives a
// write/read through GetRolloutPolicy. On SQLite the column is INTEGER; the scan
// target is a bool and database/sql converts 0/1 to false/true. On SQL Server the
// column is BIT and the driver returns a bool directly, so the same scan target
// must be a bool (see the MSSQL test). This guards against a regression that
// scans it into an int.
func TestRolloutPolicy_GateEnabledRoundtrip(t *testing.T) {
	database := setupRolloutDB(t)
	seedGroup(t, database, 1, "A")

	// No row: the default is gate enabled.
	p, err := GetRolloutPolicy(database, 1)
	if err != nil {
		t.Fatalf("get default: %v", err)
	}
	if !p.GateEnabled {
		t.Fatalf("default GateEnabled = false, want true")
	}

	// Persist false, read back false.
	if err := SaveRolloutPolicy(database, "sqlite", RolloutPolicy{GroupID: 1, GateEnabled: false, PromotionMode: "automatic", PromotionPercent: 100}); err != nil {
		t.Fatalf("save false: %v", err)
	}
	p, err = GetRolloutPolicy(database, 1)
	if err != nil {
		t.Fatalf("get after false: %v", err)
	}
	if p.GateEnabled {
		t.Fatalf("GateEnabled = true, want false")
	}

	// Persist true, read back true.
	if err := SaveRolloutPolicy(database, "sqlite", RolloutPolicy{GroupID: 1, GateEnabled: true, PromotionMode: "automatic", PromotionPercent: 100}); err != nil {
		t.Fatalf("save true: %v", err)
	}
	p, err = GetRolloutPolicy(database, 1)
	if err != nil {
		t.Fatalf("get after true: %v", err)
	}
	if !p.GateEnabled {
		t.Fatalf("GateEnabled = false, want true")
	}
}

func TestSetAgentServedApplied(t *testing.T) {
	database := setupRolloutDB(t)
	rolloutSeedAgent(t, database, "a1", "NODE-A", "cfg", "", "Success")
	if err := SetAgentServedConfig(database, "sqlite", "a1", "cfg", "SERVER-CK"); err != nil {
		t.Fatalf("SetAgentServedConfig: %v", err)
	}
	if err := SetAgentAppliedConfig(database, "sqlite", "a1", "cfg", "APPLIED-CK"); err != nil {
		t.Fatalf("SetAgentAppliedConfig: %v", err)
	}
	var served, applied string
	if err := database.QueryRow(`SELECT COALESCE(served_config_checksum,''), COALESCE(applied_config_checksum,'') FROM agents WHERE agent_id = ?`, "a1").Scan(&served, &applied); err != nil {
		t.Fatalf("select: %v", err)
	}
	if served != "SERVER-CK" || applied != "APPLIED-CK" {
		t.Fatalf("expected served=SERVER-CK applied=APPLIED-CK, got %q/%q", served, applied)
	}
}

// TestActiveGroupMembersExcludesDeletedAndMaintenance verifies the gate-progress
// member read (rollout.go) excludes deleted and in-maintenance nodes from the
// active member set, so they are not counted as healthy in the ring progress.
func TestActiveGroupMembersExcludesDeletedAndMaintenance(t *testing.T) {
	database := setupRolloutDB(t)
	seedGroup(t, database, 1, "RingA")
	rolloutSeedAgent(t, database, "a1", "node-1", "cfg", "", "success")
	assignAgent(t, database, "a1", 1)

	members, err := activeGroupMembers(database, 1)
	if err != nil {
		t.Fatalf("activeGroupMembers: %v", err)
	}
	if len(members) != 1 {
		t.Fatalf("expected 1 active member, got %d", len(members))
	}

	// Deleted -> excluded.
	if _, err := database.Exec(`UPDATE agents SET deleted_at = CURRENT_TIMESTAMP WHERE agent_id = 'a1'`); err != nil {
		t.Fatal(err)
	}
	members, err = activeGroupMembers(database, 1)
	if err != nil {
		t.Fatalf("activeGroupMembers (deleted): %v", err)
	}
	if len(members) != 0 {
		t.Fatalf("expected deleted member to be excluded, got %d", len(members))
	}

	// Restored but in maintenance -> excluded.
	if _, err := database.Exec(`UPDATE agents SET deleted_at = NULL, maintenance = 1 WHERE agent_id = 'a1'`); err != nil {
		t.Fatal(err)
	}
	members, err = activeGroupMembers(database, 1)
	if err != nil {
		t.Fatalf("activeGroupMembers (maintenance): %v", err)
	}
	if len(members) != 0 {
		t.Fatalf("expected in-maintenance member to be excluded, got %d", len(members))
	}
}

// TestActiveGroupMembersFailsClosedOnReadError verifies that a read failure on the
// per-member gate-progress query is returned (fail closed) rather than silently
// treating the node as healthy, which could open a gate too early.
func TestActiveGroupMembersFailsClosedOnReadError(t *testing.T) {
	database := setupRolloutDB(t)
	seedGroup(t, database, 1, "RingA")
	rolloutSeedAgent(t, database, "a1", "node-1", "cfg", "", "success")
	assignAgent(t, database, "a1", 1)

	database.Close()
	if _, err := activeGroupMembers(database, 1); err == nil {
		t.Fatalf("expected activeGroupMembers to return an error on a read failure (fail closed)")
	}
}
