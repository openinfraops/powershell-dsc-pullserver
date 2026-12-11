package db

import (
	"database/sql"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

// setupDriftDB creates an in-memory SQLite database with the tables needed for
// drift detection (agents + reports + the drift tables).
func setupDriftDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	database.SetMaxOpenConns(1)
	t.Cleanup(func() { database.Close() })

	stmts := []string{
		`CREATE TABLE agents (
			agent_id TEXT PRIMARY KEY,
			registered_at TIMESTAMP NULL,
			deleted_at TIMESTAMP NULL,
			node_name TEXT NULL
		)`,
		`CREATE TABLE reports (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			agent_id TEXT,
			job_id TEXT
		)`,
	}
	for _, s := range stmts {
		if _, err := database.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}
	if err := EnsureDriftSchema(database, "sqlite"); err != nil {
		t.Fatalf("EnsureDriftSchema: %v", err)
	}
	return database
}

func seedDriftAgent(t *testing.T, database *sql.DB, id string, name string) {
	t.Helper()
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name) VALUES (?, ?)`, id, name); err != nil {
		t.Fatalf("seed agent %s: %v", id, err)
	}
}

func applyDrift(t *testing.T, database *sql.DB, in DriftInput) {
	t.Helper()
	tx, err := database.Begin()
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	if err := ApplyDriftTx(tx, in); err != nil {
		_ = tx.Rollback()
		t.Fatalf("ApplyDriftTx: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit tx: %v", err)
	}
}

// driftSD builds a StatusData JSON entry carrying a MOF checksum and a single
// resource whose observed state is `desired`.
func driftSD(checksum, resourceID, resourceName string, desired bool) string {
	kind := "ResourcesNotInDesiredState"
	if desired {
		kind = "ResourcesInDesiredState"
	}
	return `{"CurrentChecksum":"` + checksum + `","` + kind + `":[{"ResourceId":"` + resourceID + `","ResourceName":"` + resourceName + `","InstanceName":"inst","ModuleName":"MSFT_x","ConfigurationName":"cfg","InDesiredState":` + boolStr(desired) + `}]}`
}

// driftSDChanged is like driftSD but sets StateChanged on the resource, used to
// simulate a resource that was out of the desired state and was auto-corrected
// during the cycle yet still ends compliant (InDesiredState=true).
func driftSDChanged(checksum, resourceID, resourceName string, stateChanged bool) string {
	return `{"CurrentChecksum":"` + checksum + `","ResourcesInDesiredState":[{"ResourceId":"` + resourceID + `","ResourceName":"` + resourceName + `","InstanceName":"inst","ModuleName":"MSFT_x","ConfigurationName":"cfg","InDesiredState":true,"StateChanged":` + boolStr(stateChanged) + `}]}`
}

func boolStr(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

func TestApplyDriftTx_RegressionOnSameConfigChange(t *testing.T) {
	database := setupDriftDB(t)
	seedDriftAgent(t, database, "a1", "NODE-A")
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	// Config checksum unchanged; resource was compliant then deviates.
	applyDrift(t, database, DriftInput{AgentID: "a1", ReportID: 1, StatusData: []string{driftSD("cksum-1", "R1", "Resource One", true)}, Now: base, Threshold: 2, Period: 24 * time.Hour})
	applyDrift(t, database, DriftInput{AgentID: "a1", ReportID: 2, StatusData: []string{driftSD("cksum-1", "R1", "Resource One", false)}, Now: base.Add(time.Minute), Threshold: 2, Period: 24 * time.Hour})

	events, err := ListDriftEvents(database, DriftEventFilter{Status: "open"})
	if err != nil {
		t.Fatalf("ListDriftEvents: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("expected 1 open drift event, got %d", len(events))
	}
	e := events[0]
	if e.DriftType != "regression" {
		t.Fatalf("expected regression, got %q", e.DriftType)
	}
	if e.AgentID != "a1" || e.NodeName != "NODE-A" || e.ResourceID != "R1" || e.ConfigChecksum != "cksum-1" {
		t.Fatalf("unexpected event: %+v", e)
	}
}

func TestApplyDriftTx_FlipAfterOscillation(t *testing.T) {
	database := setupDriftDB(t)
	seedDriftAgent(t, database, "a2", "NODE-B")
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	// desired -> not-desired (regression), -> desired (resolve), -> not-desired
	// (now beyond threshold: flip).
	applyDrift(t, database, DriftInput{AgentID: "a2", ReportID: 1, StatusData: []string{driftSD("c2", "R2", "Resource Two", true)}, Now: base, Threshold: 2, Period: 24 * time.Hour})
	applyDrift(t, database, DriftInput{AgentID: "a2", ReportID: 2, StatusData: []string{driftSD("c2", "R2", "Resource Two", false)}, Now: base.Add(1 * time.Minute), Threshold: 2, Period: 24 * time.Hour})
	applyDrift(t, database, DriftInput{AgentID: "a2", ReportID: 3, StatusData: []string{driftSD("c2", "R2", "Resource Two", true)}, Now: base.Add(2 * time.Minute), Threshold: 2, Period: 24 * time.Hour})
	applyDrift(t, database, DriftInput{AgentID: "a2", ReportID: 4, StatusData: []string{driftSD("c2", "R2", "Resource Two", false)}, Now: base.Add(3 * time.Minute), Threshold: 2, Period: 24 * time.Hour})

	events, err := ListDriftEvents(database, DriftEventFilter{Status: "open"})
	if err != nil {
		t.Fatalf("ListDriftEvents: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("expected 1 open drift event, got %d", len(events))
	}
	if events[0].DriftType != "flip" {
		t.Fatalf("expected flip, got %q", events[0].DriftType)
	}
}

func TestApplyDriftTx_ResolvesWhenBackInDesired(t *testing.T) {
	database := setupDriftDB(t)
	seedDriftAgent(t, database, "a3", "NODE-C")
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	applyDrift(t, database, DriftInput{AgentID: "a3", ReportID: 1, StatusData: []string{driftSD("c3", "R3", "Resource Three", true)}, Now: base, Threshold: 2, Period: 24 * time.Hour})
	applyDrift(t, database, DriftInput{AgentID: "a3", ReportID: 2, StatusData: []string{driftSD("c3", "R3", "Resource Three", false)}, Now: base.Add(1 * time.Minute), Threshold: 2, Period: 24 * time.Hour})
	// Back to desired -> the open event is resolved.
	applyDrift(t, database, DriftInput{AgentID: "a3", ReportID: 3, StatusData: []string{driftSD("c3", "R3", "Resource Three", true)}, Now: base.Add(2 * time.Minute), Threshold: 2, Period: 24 * time.Hour})

	open, err := ListDriftEvents(database, DriftEventFilter{Status: "open"})
	if err != nil {
		t.Fatalf("ListDriftEvents(open): %v", err)
	}
	if len(open) != 0 {
		t.Fatalf("expected no open events, got %d", len(open))
	}
	resolved, err := ListDriftEvents(database, DriftEventFilter{Status: "resolved"})
	if err != nil {
		t.Fatalf("ListDriftEvents(resolved): %v", err)
	}
	if len(resolved) != 1 {
		t.Fatalf("expected 1 resolved event, got %d", len(resolved))
	}
	if resolved[0].DriftType != "regression" {
		t.Fatalf("expected regression type on the resolved event, got %q", resolved[0].DriftType)
	}
}

func TestApplyDriftTx_NoConfigChecksumIsNoOp(t *testing.T) {
	database := setupDriftDB(t)
	seedDriftAgent(t, database, "a4", "NODE-D")
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	// No CurrentChecksum -> no drift identity, nothing may be written.
	applyDrift(t, database, DriftInput{AgentID: "a4", ReportID: 1, StatusData: []string{`{"ResourcesNotInDesiredState":[{"ResourceId":"R4","InDesiredState":false}]}`}, Now: base, Threshold: 2, Period: 24 * time.Hour})

	events, err := ListDriftEvents(database, DriftEventFilter{Status: "open"})
	if err != nil {
		t.Fatalf("ListDriftEvents: %v", err)
	}
	if len(events) != 0 {
		t.Fatalf("expected no drift events without a checksum, got %d", len(events))
	}
	var n int
	if err := database.QueryRow(`SELECT COUNT(*) FROM drift_state`).Scan(&n); err != nil {
		t.Fatalf("count drift_state: %v", err)
	}
	if n != 0 {
		t.Fatalf("expected no drift_state rows, got %d", n)
	}
}

func TestRunDriftDetection_RepeatWindowDedup(t *testing.T) {
	database := setupDriftDB(t)
	seedDriftAgent(t, database, "a5", "NODE-E")
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	applyDrift(t, database, DriftInput{AgentID: "a5", ReportID: 1, StatusData: []string{driftSD("c5", "R5", "Resource Five", true)}, Now: base, Threshold: 2, Period: 24 * time.Hour})
	applyDrift(t, database, DriftInput{AgentID: "a5", ReportID: 2, StatusData: []string{driftSD("c5", "R5", "Resource Five", false)}, Now: base.Add(1 * time.Minute), Threshold: 2, Period: 24 * time.Hour})

	repeat := 6 * time.Hour
	// First run: the event is due (never alerted) and is returned.
	first, err := RunDriftDetection(database, DriftDetectionParams{Now: base.Add(5 * time.Minute), Repeat: repeat})
	if err != nil {
		t.Fatalf("RunDriftDetection #1: %v", err)
	}
	if len(first) != 1 {
		t.Fatalf("expected 1 alerted event on first run, got %d", len(first))
	}
	// Second run within the repeat window: dedup suppresses the re-alert.
	second, err := RunDriftDetection(database, DriftDetectionParams{Now: base.Add(10 * time.Minute), Repeat: repeat})
	if err != nil {
		t.Fatalf("RunDriftDetection #2: %v", err)
	}
	if len(second) != 0 {
		t.Fatalf("expected 0 alerts within repeat window, got %d", len(second))
	}
	// Once the window elapses, the event is re-alerted.
	third, err := RunDriftDetection(database, DriftDetectionParams{Now: base.Add(5 * time.Minute).Add(repeat).Add(time.Minute), Repeat: repeat})
	if err != nil {
		t.Fatalf("RunDriftDetection #3: %v", err)
	}
	if len(third) != 1 {
		t.Fatalf("expected 1 re-alert after repeat window, got %d", len(third))
	}
}

// TestApplyDriftTx_StateChangedIsDrift reproduces the case where a consistency
// check reports a resource as compliant (InDesiredState=true) but with
// StateChanged=true (its state had to change to reach the desired state). Even
// though it ends compliant, it drifted during the cycle and must be flagged.
func TestApplyDriftTx_StateChangedIsDrift(t *testing.T) {
	database := setupDriftDB(t)
	seedDriftAgent(t, database, "a6", "NODE-F")
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	// First observation: compliant, no change -> no drift.
	applyDrift(t, database, DriftInput{AgentID: "a6", ReportID: 1, StatusData: []string{driftSDChanged("c6", "R6", "Resource Six", false)}, Now: base, Threshold: 2, Period: 24 * time.Hour})
	// Next cycle: still compliant but StateChanged=true -> it drifted (auto-corrected).
	applyDrift(t, database, DriftInput{AgentID: "a6", ReportID: 2, StatusData: []string{driftSDChanged("c6", "R6", "Resource Six", true)}, Now: base.Add(1 * time.Minute), Threshold: 2, Period: 24 * time.Hour})

	open, err := ListDriftEvents(database, DriftEventFilter{Status: "open"})
	if err != nil {
		t.Fatalf("ListDriftEvents(open): %v", err)
	}
	if len(open) != 1 {
		t.Fatalf("expected 1 open drift event from a StateChanged resource, got %d", len(open))
	}
	if open[0].DriftType != "regression" {
		t.Fatalf("expected regression, got %q", open[0].DriftType)
	}
	if open[0].ResourceID != "R6" || open[0].ConfigChecksum != "c6" {
		t.Fatalf("unexpected event: %+v", open[0])
	}
}

// TestApplyDriftTx_StateChangedResolves verifies that once a StateChanged
// resource stops changing (StateChanged=false, InDesiredState=true), the open
// drift event is resolved.
func TestApplyDriftTx_StateChangedResolves(t *testing.T) {
	database := setupDriftDB(t)
	seedDriftAgent(t, database, "a7", "NODE-G")
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	applyDrift(t, database, DriftInput{AgentID: "a7", ReportID: 1, StatusData: []string{driftSDChanged("c7", "R7", "Resource Seven", false)}, Now: base, Threshold: 2, Period: 24 * time.Hour})
	applyDrift(t, database, DriftInput{AgentID: "a7", ReportID: 2, StatusData: []string{driftSDChanged("c7", "R7", "Resource Seven", true)}, Now: base.Add(1 * time.Minute), Threshold: 2, Period: 24 * time.Hour})
	// Back to stable: no change, in desired -> resolve.
	applyDrift(t, database, DriftInput{AgentID: "a7", ReportID: 3, StatusData: []string{driftSDChanged("c7", "R7", "Resource Seven", false)}, Now: base.Add(2 * time.Minute), Threshold: 2, Period: 24 * time.Hour})

	open, err := ListDriftEvents(database, DriftEventFilter{Status: "open"})
	if err != nil {
		t.Fatalf("ListDriftEvents(open): %v", err)
	}
	if len(open) != 0 {
		t.Fatalf("expected no open events after stabilization, got %d", len(open))
	}
	resolved, err := ListDriftEvents(database, DriftEventFilter{Status: "resolved"})
	if err != nil {
		t.Fatalf("ListDriftEvents(resolved): %v", err)
	}
	if len(resolved) != 1 {
		t.Fatalf("expected 1 resolved event, got %d", len(resolved))
	}
}

// TestApplyDriftTx_StateChangedOscillationFlip verifies that a resource
// oscillating between StateChanged=true and StateChanged=false (being
// auto-corrected then drifting again) is flagged as a flip beyond the threshold.
func TestApplyDriftTx_StateChangedOscillationFlip(t *testing.T) {
	database := setupDriftDB(t)
	seedDriftAgent(t, database, "a8", "NODE-H")
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	// compliant(no change) -> drifted(changed) -> compliant -> drifted(changed)
	applyDrift(t, database, DriftInput{AgentID: "a8", ReportID: 1, StatusData: []string{driftSDChanged("c8", "R8", "Resource Eight", false)}, Now: base, Threshold: 2, Period: 24 * time.Hour})
	applyDrift(t, database, DriftInput{AgentID: "a8", ReportID: 2, StatusData: []string{driftSDChanged("c8", "R8", "Resource Eight", true)}, Now: base.Add(1 * time.Minute), Threshold: 2, Period: 24 * time.Hour})
	applyDrift(t, database, DriftInput{AgentID: "a8", ReportID: 3, StatusData: []string{driftSDChanged("c8", "R8", "Resource Eight", false)}, Now: base.Add(2 * time.Minute), Threshold: 2, Period: 24 * time.Hour})
	applyDrift(t, database, DriftInput{AgentID: "a8", ReportID: 4, StatusData: []string{driftSDChanged("c8", "R8", "Resource Eight", true)}, Now: base.Add(3 * time.Minute), Threshold: 2, Period: 24 * time.Hour})

	open, err := ListDriftEvents(database, DriftEventFilter{Status: "open"})
	if err != nil {
		t.Fatalf("ListDriftEvents(open): %v", err)
	}
	if len(open) != 1 {
		t.Fatalf("expected 1 open flip event, got %d", len(open))
	}
	if open[0].DriftType != "flip" {
		t.Fatalf("expected flip, got %q", open[0].DriftType)
	}
}
