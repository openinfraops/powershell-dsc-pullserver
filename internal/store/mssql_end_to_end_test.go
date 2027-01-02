package store

import (
	"database/sql"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
)

// TestMSSQL_EndToEnd is the committed end-to-end smoke test that replaces the
// throw-away 40-check script used during the SQL Server acceptance run. It only
// runs when MSSQL_TEST_PASSWORD is set (the `mssql-test` CI job); otherwise it
// skips instantly so the normal unit-test run stays fast.
//
// It drives a full workflow on a real engine: migrate a fresh database, create a
// user, a group with a rule, a dependency, a node with tags, run a rollout
// monitor pass, force and freeze a gate, record a report and a drift event,
// resolve the drift, and read every artefact back.
func TestMSSQL_EndToEnd(t *testing.T) {
	host, port, user, pass := mssqlTestConfig(t)
	db := mssqlFreshTestDB(t, user, pass, host, port)

	// force config.Current to the mssql driver so InsertReturningID / insert
	// helpers use the OUTPUT INSERTED.id path (the realistic production state).
	prev := config.Current
	config.Current = &config.AppConfig{Database: config.DBConfig{Driver: "mssql"}}
	t.Cleanup(func() { config.Current = prev })

	const actor = "admin@example.test"
	const agentID = "SRV-01"
	const nodeName = "node-1"
	const checksum = "AABBCCDD00112233E2E"

	// 1. Create a user (as the API does) and read it back.
	userID, err := InsertReturningID(db, `INSERT INTO users (first_name, last_name, email, password_hash, role, is_active) VALUES (?, ?, ?, ?, ?, ?)`,
		"Ada", "Lovelace", "ada@example.test", "x", "user", true)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if userID <= 0 {
		t.Fatalf("create user returned id %d, want positive", userID)
	}
	gotUserID, gotRole, err := GetUserRole(db, "ada@example.test")
	if err != nil {
		t.Fatalf("GetUserRole: %v", err)
	}
	if gotUserID != userID || gotRole != "user" {
		t.Fatalf("GetUserRole = (%d, %q), want (%d, %q)", gotUserID, gotRole, userID, "user")
	}

	// 2. Create two deployment groups and read them back.
	gid1, err := CreateGroup(db, "canary", "first ring", 1)
	if err != nil {
		t.Fatalf("CreateGroup canary: %v", err)
	}
	gid2, err := CreateGroup(db, "pilot", "second ring", 2)
	if err != nil {
		t.Fatalf("CreateGroup pilot: %v", err)
	}
	if gid1 <= 0 || gid2 <= 0 || gid1 == gid2 {
		t.Fatalf("group ids = (%d, %d), want two distinct positive ids", gid1, gid2)
	}
	g1, err := GetGroupByName(db, "canary")
	if err != nil || g1 == nil {
		t.Fatalf("GetGroupByName(canary) = %+v, err=%v", g1, err)
	}
	if g1.ID != gid1 {
		t.Fatalf("GetGroupByName id = %d, want %d", g1.ID, gid1)
	}

	// 3. Create a membership rule (match_on must be 'tag' or 'both').
	ruleID, err := CreateGroupRule(db, gid1, "both", "^SRV-", "env", "prod", 0, true)
	if err != nil {
		t.Fatalf("CreateGroupRule: %v", err)
	}
	if ruleID <= 0 {
		t.Fatalf("CreateGroupRule returned id %d, want positive", ruleID)
	}
	rules, err := ListGroupRules(db, gid1)
	if err != nil {
		t.Fatalf("ListGroupRules: %v", err)
	}
	if len(rules) != 1 || rules[0].ID != ruleID {
		t.Fatalf("ListGroupRules = %d rule(s), want 1 with id %d", len(rules), ruleID)
	}

	// 4. Create a dependency (two distinct positive ids).
	if err := AddGroupDependency(db, gid1, gid2); err != nil {
		t.Fatalf("AddGroupDependency: %v", err)
	}
	deps, err := ListGroupDependencies(db, gid1)
	if err != nil {
		t.Fatalf("ListGroupDependencies: %v", err)
	}
	if len(deps) != 1 || deps[0] != gid2 {
		t.Fatalf("ListGroupDependencies = %v, want [%d]", deps, gid2)
	}

	// 5. Create a node with tags that the rule matches, and read it back.
	if _, err := db.Exec(`INSERT INTO agents (agent_id, node_name) VALUES (?, ?)`, agentID, nodeName); err != nil {
		t.Fatalf("insert agent: %v", err)
	}
	if err := SetAgentTag(db, "mssql", agentID, "env", "prod"); err != nil {
		t.Fatalf("SetAgentTag env=prod: %v", err)
	}
	if err := SetAgentTag(db, "mssql", agentID, "env", "prod"); err != nil {
		t.Fatalf("SetAgentTag env=prod (upsert): %v", err)
	}
	if err := SetAgentTag(db, "mssql", agentID, "tier", "1"); err != nil {
		t.Fatalf("SetAgentTag tier=1: %v", err)
	}
	ns := NewNodeStore(db, "mssql")
	ag, err := ns.GetAgentByID(agentID)
	if err != nil {
		t.Fatalf("GetAgentByID: %v", err)
	}
	if ag == nil || ag.AgentId != agentID || ag.NodeName != nodeName {
		t.Fatalf("GetAgentByID = %+v, want agent %s / node %s", ag, agentID, nodeName)
	}
	tags, err := GetAgentTags(db, agentID)
	if err != nil {
		t.Fatalf("GetAgentTags: %v", err)
	}
	if got := tags["env"]; len(got) != 1 || got[0] != "prod" {
		t.Fatalf("tags[env] = %v, want [prod]", got)
	}

	// 6. Turn on the deploy-by-group master switch and run a rollout monitor pass.
	if _, err := db.Exec(`UPDATE dsc_settings SET group_deployment_enabled = 1 WHERE id = 1`); err != nil {
		t.Fatalf("enable rollout master: %v", err)
	}
	msg, err := RunRolloutMonitor(db, "mssql")
	if err != nil {
		t.Fatalf("RunRolloutMonitor: %v", err)
	}
	if msg == "" {
		t.Fatal("RunRolloutMonitor returned an empty summary")
	}

	// 7. Force, freeze, then unfreeze the gate, reading the state each time.
	// Unfreezing evaluates the gate again: it returns to what the monitor decided,
	// closed here because canary depends on pilot, which has proven nothing.
	g, err := GetGroupGate(db, gid1)
	if err != nil {
		t.Fatalf("GetGroupGate (evaluated): %v", err)
	}
	if g.State != GateStateClosed {
		t.Fatalf("gate state after the monitor = %q, want %q", g.State, GateStateClosed)
	}
	if err := ForceGroupGateOpen(db, "mssql", gid1, actor, "promote canary"); err != nil {
		t.Fatalf("ForceGroupGateOpen: %v", err)
	}
	g, err = GetGroupGate(db, gid1)
	if err != nil {
		t.Fatalf("GetGroupGate (forced): %v", err)
	}
	if g.State != GateStateForcedOpen {
		t.Fatalf("gate state after force = %q, want %q", g.State, GateStateForcedOpen)
	}
	if err := FreezeGroupGate(db, "mssql", gid1, actor, "rollback canary"); err != nil {
		t.Fatalf("FreezeGroupGate: %v", err)
	}
	g, err = GetGroupGate(db, gid1)
	if err != nil {
		t.Fatalf("GetGroupGate (frozen): %v", err)
	}
	if g.State != GateStateFrozen || !g.FrozenManually {
		t.Fatalf("gate state after freeze = %q (frozen_manually=%v), want %q", g.State, g.FrozenManually, GateStateFrozen)
	}
	if err := UnfreezeGroupGate(db, "mssql", gid1, actor, "resume canary"); err != nil {
		t.Fatalf("UnfreezeGroupGate: %v", err)
	}
	g, err = GetGroupGate(db, gid1)
	if err != nil {
		t.Fatalf("GetGroupGate (unfrozen): %v", err)
	}
	if g.State != GateStateClosed || g.FrozenManually {
		t.Fatalf("gate state after unfreeze = %q (frozen_manually=%v), want %q", g.State, g.FrozenManually, GateStateClosed)
	}

	// 8. Record a report + drift event (open), then resolve it, reading each back.
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	// Baseline: resource is compliant.
	recordReportAndDrift(t, db, agentID, "JOB-1", []string{driftSD(checksum, "R1", "Res1", true)},
		DriftInput{AgentID: agentID, Now: base, Threshold: 2, Period: 24 * time.Hour})
	// Deviate: resource now out of desired state -> an open drift event.
	recordReportAndDrift(t, db, agentID, "JOB-2", []string{driftSD(checksum, "R1", "Res1", false)},
		DriftInput{AgentID: agentID, Now: base.Add(time.Minute), Threshold: 2, Period: 24 * time.Hour})

	// DEBUG: dump drift_state and drift_events
	open, err := ListDriftEvents(db, DriftEventFilter{Status: "open", AgentID: agentID})
	if err != nil {
		t.Fatalf("ListDriftEvents(open): %v", err)
	}
	if len(open) != 1 || open[0].Status != "open" {
		t.Fatalf("open drift events = %d (status %v), want exactly 1 open event", len(open), statuses(open))
	}

	// Resolve: resource back in desired state with no state change.
	recordReportAndDrift(t, db, agentID, "JOB-3", []string{driftSD(checksum, "R1", "Res1", true)},
		DriftInput{AgentID: agentID, Now: base.Add(2 * time.Minute), Threshold: 2, Period: 24 * time.Hour})
	resolved, err := ListDriftEvents(db, DriftEventFilter{Status: "resolved", AgentID: agentID})
	if err != nil {
		t.Fatalf("ListDriftEvents(resolved): %v", err)
	}
	if len(resolved) != 1 || resolved[0].Status != "resolved" {
		t.Fatalf("resolved drift events = %d (status %v), want exactly 1 resolved event", len(resolved), statuses(resolved))
	}

	// 9. Read the recorded report back.
	raw, err := ns.GetLatestReport(agentID)
	if err != nil {
		t.Fatalf("GetLatestReport: %v", err)
	}
	if raw == "" {
		t.Fatal("GetLatestReport returned an empty raw_json")
	}

	// 10. The group gate event was recorded for the force/freeze actions.
	events, err := ListGroupGateEvents(db, gid1, 10)
	if err != nil {
		t.Fatalf("ListGroupGateEvents: %v", err)
	}
	if len(events) < 2 {
		t.Fatalf("expected at least 2 gate events (force + freeze), got %d", len(events))
	}
}

// recordReportAndDrift inserts a report row and applies the drift input in the
// same transaction, linking the report id into the drift input. It returns the
// generated report id.
func recordReportAndDrift(t *testing.T, db *sql.DB, agentID, jobID string, statusData []string, in DriftInput) int64 {
	t.Helper()
	tx, err := db.Begin()
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	defer func() { _ = tx.Rollback() }()

	// Carry the status data into the drift input so ApplyDriftTx sees the same
	// resources that were written into the report row.
	in.StatusData = statusData

	statusDataJSON := "["
	for i, s := range statusData {
		if i > 0 {
			statusDataJSON += ","
		}
		statusDataJSON += s
	}
	statusDataJSON += "]"

	id, err := InsertReturningIDTx(tx, `INSERT INTO reports (agent_id, job_id, status, start_time, end_time, status_data, mof_applied, raw_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		agentID, jobID, "Success", "2026-01-01T12:00:00Z", "2026-01-01T12:00:01Z", statusDataJSON, 1, `{"agent":"`+agentID+`"}`, NowValue("mssql"))
	if err != nil {
		t.Fatalf("insert report: %v", err)
	}
	in.ReportID = id
	if err := ApplyDriftTx(tx, in); err != nil {
		t.Fatalf("ApplyDriftTx: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit tx: %v", err)
	}
	return id
}

func statuses(events []DriftEvent) []string {
	out := make([]string, 0, len(events))
	for _, e := range events {
		out = append(out, e.Status)
	}
	return out
}
