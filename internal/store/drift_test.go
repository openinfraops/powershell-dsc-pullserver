package store

import (
	"database/sql"
	"strconv"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

// setupDriftDB creates an in-memory SQLite database with the full production
// schema applied via the migration runner (the single source of truth), so the
// drift tables exist as on any real install.
func setupDriftDB(t *testing.T) *sql.DB {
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

// TestApplyDriftTx_ConfigChecksumChangeResolvesStaleEvent reproduces the case
// where a node applies a new configuration (new MOF checksum) while a resource is
// still drifting under the previous checksum. The open drift event is keyed by
// the old checksum, so the compliant report under the new checksum must resolve
// it; otherwise the alert stays "open" forever and keeps re-firing on the repeat
// window (the retention task only purges already-resolved rows).
func TestApplyDriftTx_ConfigChecksumChangeResolvesStaleEvent(t *testing.T) {
	database := setupDriftDB(t)
	seedDriftAgent(t, database, "a9", "NODE-I")
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	// Old config (cksum-old): compliant, then the resource drifts -> open event.
	applyDrift(t, database, DriftInput{AgentID: "a9", ReportID: 1, StatusData: []string{driftSD("cksum-old", "R9", "Resource Nine", true)}, Now: base, Threshold: 2, Period: 24 * time.Hour})
	applyDrift(t, database, DriftInput{AgentID: "a9", ReportID: 2, StatusData: []string{driftSD("cksum-old", "R9", "Resource Nine", false)}, Now: base.Add(1 * time.Minute), Threshold: 2, Period: 24 * time.Hour})

	openBefore, err := ListDriftEvents(database, DriftEventFilter{Status: "open"})
	if err != nil {
		t.Fatalf("ListDriftEvents(open) before: %v", err)
	}
	if len(openBefore) != 1 {
		t.Fatalf("expected 1 open drift event before the config change, got %d", len(openBefore))
	}
	if openBefore[0].ConfigChecksum != "cksum-old" {
		t.Fatalf("expected the open event under cksum-old, got %q", openBefore[0].ConfigChecksum)
	}

	// New config (cksum-new): the same resource is now compliant with no change.
	// This is a fresh checksum, so the drift_state row for cksum-new is created on
	// first sight; the stale open event under cksum-old must still be resolved.
	applyDrift(t, database, DriftInput{AgentID: "a9", ReportID: 3, StatusData: []string{driftSD("cksum-new", "R9", "Resource Nine", true)}, Now: base.Add(2 * time.Minute), Threshold: 2, Period: 24 * time.Hour})

	openAfter, err := ListDriftEvents(database, DriftEventFilter{Status: "open"})
	if err != nil {
		t.Fatalf("ListDriftEvents(open) after: %v", err)
	}
	if len(openAfter) != 0 {
		t.Fatalf("expected the stale open event to be resolved after the config change, got %d open events", len(openAfter))
	}

	resolved, err := ListDriftEvents(database, DriftEventFilter{Status: "resolved"})
	if err != nil {
		t.Fatalf("ListDriftEvents(resolved): %v", err)
	}
	if len(resolved) != 1 {
		t.Fatalf("expected 1 resolved event after the config change, got %d", len(resolved))
	}
	if resolved[0].ConfigChecksum != "cksum-old" {
		t.Fatalf("expected the resolved event to be the cksum-old one, got %q", resolved[0].ConfigChecksum)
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

// driftSDMany builds a StatusData entry carrying a MOF checksum and `n` resources
// that are all NOT in the desired state, under distinct ResourceIds.
func driftSDMany(checksum string, n int) string {
	var b strings.Builder
	b.WriteString(`{"CurrentChecksum":"` + checksum + `","ResourcesNotInDesiredState":[`)
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"ResourceId":"r` + string(rune('a'+i)) + `","ResourceName":"res` + intStr(i) + `","InstanceName":"inst","ModuleName":"MSFT_x","ConfigurationName":"cfg","InDesiredState":false}`)
	}
	b.WriteString(`]}`)
	return b.String()
}

func intStr(v int) string {
	return strconv.Itoa(v)
}

// TestApplyDriftTx_ResourceCapTruncates verifies that a report carrying more
// resources than the configured cap records only the first cap resources, so
// one report cannot create an unbounded number of drift_state rows.
func TestApplyDriftTx_ResourceCapTruncates(t *testing.T) {
	database := setupDriftDB(t)
	seedDriftAgent(t, database, "cap1", "NODE-CAP")
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	// 10 resources, cap 3: only 3 drift_state rows may be created.
	applyDrift(t, database, DriftInput{
		AgentID:      "cap1",
		ReportID:     1,
		StatusData:   []string{driftSDMany("ccap", 10)},
		Now:          base,
		MaxResources: 3,
	})

	var count int
	if err := database.QueryRow(`SELECT COUNT(*) FROM drift_state`).Scan(&count); err != nil {
		t.Fatalf("count drift_state: %v", err)
	}
	if count != 3 {
		t.Fatalf("expected 3 drift_state rows after cap, got %d", count)
	}
}

// TestPurgeOldDriftEvents verifies that resolved drift events older than the
// retention window are deleted while open events (active drift) are kept.
func TestPurgeOldDriftEvents(t *testing.T) {
	database := setupDriftDB(t)
	seedDriftAgent(t, database, "ret1", "NODE-RET")

	// Timestamps are set with SQL datetime expressions so the stored value is
	// exactly what the purge query compares against.
	mkEvent := func(resourceID, status, lastSeenExpr string) {
		t.Helper()
		_, err := database.Exec(`INSERT INTO drift_events (agent_id, config_checksum, config_version, resource_id, drift_type, transition_count, status, first_seen, last_seen) VALUES (?,?,?,?,?,?,?, `+lastSeenExpr+`, `+lastSeenExpr+`)`,
			"ret1", "ccfg", "v1", resourceID, "regression", 1, status)
		if err != nil {
			t.Fatalf("insert event %s: %v", resourceID, err)
		}
	}
	// Two old resolved (should be purged), one old open, one recent resolved.
	mkEvent("res-old-1", "resolved", "datetime('now','-40 days')")
	mkEvent("res-old-2", "resolved", "datetime('now','-40 days')")
	mkEvent("open-old", "open", "datetime('now','-40 days')")
	mkEvent("res-recent", "resolved", "datetime('now','-1 hour')")

	deleted, err := PurgeOldDriftEvents(database, "sqlite", 30)
	if err != nil {
		t.Fatalf("PurgeOldDriftEvents: %v", err)
	}
	if deleted != 2 {
		t.Fatalf("expected 2 deleted, got %d", deleted)
	}

	var remaining int
	if err := database.QueryRow(`SELECT COUNT(*) FROM drift_events`).Scan(&remaining); err != nil {
		t.Fatalf("count: %v", err)
	}
	if remaining != 2 {
		t.Fatalf("expected 2 remaining events (open + recent), got %d", remaining)
	}
}
