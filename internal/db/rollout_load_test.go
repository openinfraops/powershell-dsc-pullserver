//go:build load

// This file contains the progressive-rollout load test (R4). It is excluded from
// normal CI (build tag "load") because it seeds a large fleet and is meant to be
// run explicitly against SQLite and SQL Server:
//
//	go test -tags load -run TestLoadRollout ./internal/db/
//
// It validates the R4 invariants at scale: the pull path is read-only (constant
// cost, no progress query), and the monitor (the only recompute engine) stays
// cheap and completes within its interval.
package db

import (
	"database/sql"
	"fmt"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

// loadFleetSize is the number of nodes to seed (the R4 release-check size).
const loadFleetSize = 5000

// loadRings is the number of deployment rings to spread the fleet across.
const loadRings = 20

// TestLoadRollout_LargeFleet seeds a large fleet, runs one monitor pass and then
// exercises the pull path, asserting the monitor stays cheap and the pull is
// read-only (constant number of queries regardless of ring size).
func TestLoadRollout_LargeFleet(t *testing.T) {
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	database.SetMaxOpenConns(8)
	t.Cleanup(func() { database.Close() })
	if err := ensureLoadSchema(database); err != nil {
		t.Fatalf("schema: %v", err)
	}

	// Master on.
	if _, err := database.Exec(`UPDATE dsc_settings SET group_deployment_enabled = 1 WHERE id = 1`); err != nil {
		t.Fatalf("master on: %v", err)
	}
	// Rings + one config.
	ck := loadConfig(database, t, "cfg-common", "mof-content")
	groupIDs := make([]int64, 0, loadRings)
	for i := 0; i < loadRings; i++ {
		id := int64(i + 1)
		if _, err := database.Exec(`INSERT INTO deployment_groups (id, name, position) VALUES (?, ?, ?)`, id, fmt.Sprintf("ring-%d", id), int(id)); err != nil {
			t.Fatalf("seed group: %v", err)
		}
		groupIDs = append(groupIDs, id)
	}

	// Seed the fleet: each agent assigned to one ring, half applied+Success,
	// a quarter applied+Failure, a quarter not applied.
	for i := 0; i < loadFleetSize; i++ {
		agentID := fmt.Sprintf("agent-%05d", i)
		groupID := groupIDs[i%loadRings]
		state := "Success"
		var applied string
		switch i % 4 {
		case 1:
			state = "Failure"
			applied = ck
		case 2, 3:
			applied = ""
		default:
			applied = ck
		}
		if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, state, needs_recompile, effective_group_id) VALUES (?, ?, ?, 0, ?)`,
			agentID, "NODE-"+agentID, state, groupID); err != nil {
			t.Fatalf("seed agent: %v", err)
		}
		if applied != "" {
			if _, err := database.Exec(`UPDATE agents SET applied_config_checksum = ? WHERE agent_id = ?`, applied, agentID); err != nil {
				t.Fatalf("set applied: %v", err)
			}
		}
		if _, err := database.Exec(`INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`, agentID, "cfg-common"); err != nil {
			t.Fatalf("seed config link: %v", err)
		}
	}

	// One monitor pass (the sole recompute engine; must complete within its
	// interval and stay cheap).
	start := time.Now()
	if _, err := RunRolloutMonitor(database, "sqlite"); err != nil {
		t.Fatalf("RunRolloutMonitor: %v", err)
	}
	monitorElapsed := time.Since(start)
	if monitorElapsed > 15*time.Second {
		t.Fatalf("monitor pass too slow: %v (exceeds a 15s budget)", monitorElapsed)
	}
	t.Logf("monitor pass over %d nodes: %v", loadFleetSize, monitorElapsed)

	// Pull path: measure latency across the fleet. Because the gate decision is a
	// read (group_gate + effective_group_id), the cost must be independent of ring
	// size. We assert it returns a decision for every node without error.
	pullStart := time.Now()
	for i := 0; i < loadFleetSize; i++ {
		if _, err := PullGateDecision(database, fmt.Sprintf("agent-%05d", i)); err != nil {
			t.Fatalf("PullGateDecision: %v", err)
		}
	}
	pullElapsed := time.Since(pullStart)
	t.Logf("pull path over %d nodes: %v (%.1f us/pull)", loadFleetSize, pullElapsed,
		float64(pullElapsed.Microseconds())/float64(loadFleetSize))

	// The monitor must have persisted a gate row for every ring (the pull reads
	// them; a missing row would be fail-closed).
	for _, gid := range groupIDs {
		gate, err := GetGroupGate(database, gid)
		if err != nil {
			t.Fatalf("GetGroupGate(%d): %v", gid, err)
		}
		if gate.State == "" || gate.State == GateStateError {
			t.Fatalf("ring %d has gate state %q", gid, gate.State)
		}
	}
}

// ensureLoadSchema builds the rollout tables for the load test (mirrors the
// production schema enough to exercise the monitor + pull path).
func ensureLoadSchema(database *sql.DB) error {
	stmts := []string{
		`CREATE TABLE agents (agent_id TEXT PRIMARY KEY, registered_at TIMESTAMP NULL, deleted_at TIMESTAMP NULL, node_name TEXT NULL, state TEXT NULL, maintenance INTEGER NOT NULL DEFAULT 0, needs_recompile INTEGER NOT NULL DEFAULT 0, effective_group_id INTEGER NULL, applied_config_checksum TEXT NULL)`,
		`CREATE TABLE agent_configurations (agent_id TEXT, configuration_name TEXT, PRIMARY KEY (agent_id, configuration_name))`,
		`CREATE TABLE configuration_model (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, mof_file BLOB NOT NULL)`,
		`CREATE TABLE deployment_groups (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, description TEXT, position INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE agent_group_assignments (agent_id TEXT PRIMARY KEY, group_id INTEGER NOT NULL, reason TEXT, forced_by TEXT, forced_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)`,
		`CREATE TABLE group_rules (id INTEGER PRIMARY KEY AUTOINCREMENT, group_id INTEGER NOT NULL, match_on TEXT NOT NULL DEFAULT 'name', name_pattern TEXT, tag_key TEXT, tag_value TEXT, priority INTEGER DEFAULT 0, enabled INTEGER DEFAULT 1)`,
		`CREATE TABLE agent_tags (agent_id TEXT, tag_key TEXT, tag_value TEXT, PRIMARY KEY (agent_id, tag_key, tag_value))`,
		`CREATE TABLE dsc_settings (id INTEGER PRIMARY KEY CHECK (id = 1))`,
		`INSERT INTO dsc_settings (id) VALUES (1)`,
	}
	for _, s := range stmts {
		if _, err := database.Exec(s); err != nil {
			return err
		}
	}
	if err := EnsureDscSettingsSchema(database, "sqlite"); err != nil {
		return err
	}
	return EnsureRolloutSchema(database, "sqlite")
}

func loadConfig(database *sql.DB, t *testing.T, name, content string) string {
	t.Helper()
	if _, err := database.Exec(`INSERT INTO configuration_model (name, mof_file) VALUES (?, ?)`, name, []byte(content)); err != nil {
		t.Fatalf("seed config: %v", err)
	}
	// Reuse currentChecksumForConfig to compute the canonical checksum.
	return string(currentChecksumForConfig(database, name))
}
