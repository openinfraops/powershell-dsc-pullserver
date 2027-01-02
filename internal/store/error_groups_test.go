package store

import (
	"database/sql"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"

	_ "modernc.org/sqlite"
)

// setupErrorDB creates an in-memory SQLite database with the tables needed for
// error grouping.
func setupErrorDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	// Forces a single connection: with ":memory:", each connection has its own
	// database, so multiple connections would see different tables.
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
		`CREATE TABLE configuration_model (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			original_name TEXT,
			upload_date TIMESTAMP,
			uploaded_by TEXT
		)`,
		`CREATE TABLE agent_tags (
			agent_id TEXT,
			tag_key TEXT NOT NULL,
			tag_value TEXT NOT NULL,
			PRIMARY KEY (agent_id, tag_key, tag_value)
		)`,
		`CREATE TABLE error_groups (
			fingerprint TEXT PRIMARY KEY,
			category TEXT,
			resource_type TEXT,
			sample_message TEXT,
			first_seen TIMESTAMP,
			last_seen TIMESTAMP,
			first_config_version TEXT,
			status TEXT DEFAULT 'open',
			status_changed_by TEXT,
			status_changed_at TIMESTAMP,
			note TEXT,
			last_alerted_at TIMESTAMP,
			archived INTEGER DEFAULT 0
		)`,
		`CREATE TABLE error_occurrences (
			fingerprint TEXT,
			node_id TEXT,
			first_seen TIMESTAMP,
			last_seen TIMESTAMP,
			count INTEGER DEFAULT 1,
			last_report_id INTEGER,
			PRIMARY KEY (fingerprint, node_id)
		)`,
		`CREATE INDEX idx_error_occ_fp_lastseen ON error_occurrences(fingerprint, last_seen)`,
		`CREATE INDEX idx_error_occ_node ON error_occurrences(node_id)`,
	}
	for _, s := range stmts {
		if _, err := database.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}
	return database
}

func seedErrAgent(t *testing.T, database *sql.DB, id string, registeredAt time.Time) {
	t.Helper()
	if _, err := database.Exec(`INSERT INTO agents (agent_id, registered_at) VALUES (?, ?)`, id, formatDBTime(registeredAt)); err != nil {
		t.Fatalf("seed agent %s: %v", id, err)
	}
}

func applyErrorGroups(t *testing.T, database *sql.DB, in ErrorGroupWriteInput) {
	t.Helper()
	tx, err := database.Begin()
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	if err := ApplyErrorGroupsTx(tx, in); err != nil {
		_ = tx.Rollback()
		t.Fatalf("ApplyErrorGroupsTx: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit tx: %v", err)
	}
}

func TestApplyErrorGroupsTx_GroupsIdenticalErrors(t *testing.T) {
	database := setupErrorDB(t)
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	// Two nodes, same error (different GUID and path) -> a single fingerprint.
	for _, node := range []string{"n1", "n2"} {
		seedErrAgent(t, database, node, base.Add(-time.Hour))
		applyErrorGroups(t, database, ErrorGroupWriteInput{
			AgentID: node, ReportID: 1,
			Errors: []string{},
			StatusData: []string{
				`{"InDesiredState":false,"ModuleName":"MSFT_x","ResourceId":"R1","Message":"Failed on ` + node + ` accessing C:\\data\\file.txt guid 12345678-1234-1234-1234-123456789012"}`,
			},
			Now: base, Rules: nil, DailyLimit: 1000,
		})
	}

	groups, err := ListErrorGroups(database, ErrorGroupFilter{})
	if err != nil {
		t.Fatalf("ListErrorGroups: %v", err)
	}
	if len(groups) != 1 {
		t.Fatalf("expected 1 group, got %d: %+v", len(groups), groups)
	}
	if groups[0].NodeCount != 2 {
		t.Fatalf("NodeCount = %d, want 2", groups[0].NodeCount)
	}
}

func TestApplyErrorGroupsTx_DistinctHRESULTNeverMerged(t *testing.T) {
	database := setupErrorDB(t)
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	seedErrAgent(t, database, "n1", base.Add(-time.Hour))

	for _, msg := range []string{"Access denied 0x80070005", "Access denied 0x80070006"} {
		applyErrorGroups(t, database, ErrorGroupWriteInput{
			AgentID: "n1", ReportID: 1,
			Errors: []string{msg}, StatusData: []string{},
			Now: base, Rules: nil, DailyLimit: 1000,
		})
	}
	var n int
	if err := database.QueryRow(`SELECT COUNT(*) FROM error_groups`).Scan(&n); err != nil {
		t.Fatalf("count groups: %v", err)
	}
	if n != 2 {
		t.Fatalf("expected 2 groups for distinct HRESULTs, got %d", n)
	}
}

func TestApplyErrorGroupsTx_CategoriesAndRedaction(t *testing.T) {
	database := setupErrorDB(t)
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	seedErrAgent(t, database, "n1", base.Add(-time.Hour))

	applyErrorGroups(t, database, ErrorGroupWriteInput{
		AgentID: "n1", ReportID: 1,
		Errors: []string{"The module MSFT_x is not found password=secret123"}, StatusData: []string{},
		Now: base, Rules: nil, DailyLimit: 1000,
	})

	groups, _ := ListErrorGroups(database, ErrorGroupFilter{})
	if len(groups) != 1 {
		t.Fatalf("expected 1 group, got %d", len(groups))
	}
	if groups[0].Category != "module_missing" {
		t.Fatalf("category = %q, want module_missing", groups[0].Category)
	}
	if groups[0].SampleMessage != "The module MSFT_x is not found password=<REDACTED>" {
		t.Fatalf("sample_message = %q, want redacted", groups[0].SampleMessage)
	}
}

func TestApplyErrorGroupsTx_DailyFingerprintLimit(t *testing.T) {
	database := setupErrorDB(t)
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	seedErrAgent(t, database, "n1", base.Add(-time.Hour))

	// Limit to 2 fingerprints/day for this node: the 3rd distinct error must not
	// create an additional group.
	limit := 2
	for i := 0; i < 3; i++ {
		applyErrorGroups(t, database, ErrorGroupWriteInput{
			AgentID: "n1", ReportID: int64(i + 1),
			Errors: []string{"distinct error message number " + string(rune('A'+i))}, StatusData: []string{},
			Now: base, Rules: nil, DailyLimit: limit,
		})
	}
	var n int
	if err := database.QueryRow(`SELECT COUNT(*) FROM error_groups`).Scan(&n); err != nil {
		t.Fatalf("count groups: %v", err)
	}
	if n != limit {
		t.Fatalf("expected %d groups (daily limit), got %d", limit, n)
	}
}

func TestUpdateAndGetErrorGroupStatus(t *testing.T) {
	database := setupErrorDB(t)
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	seedErrAgent(t, database, "n1", base.Add(-time.Hour))
	applyErrorGroups(t, database, ErrorGroupWriteInput{
		AgentID: "n1", ReportID: 1,
		Errors: []string{"boom"}, StatusData: []string{},
		Now: base, Rules: nil, DailyLimit: 1000,
	})
	groups, _ := ListErrorGroups(database, ErrorGroupFilter{})
	fp := groups[0].Fingerprint

	rows, err := UpdateErrorGroupStatus(database, fp, "resolved", "admin@example.com", "fixed by config", base.Add(time.Hour))
	if err != nil || rows != 1 {
		t.Fatalf("UpdateErrorGroupStatus rows=%d err=%v", rows, err)
	}
	g, err := GetErrorGroup(database, fp)
	if err != nil || g == nil {
		t.Fatalf("GetErrorGroup: %v", err)
	}
	if g.Status != "resolved" || g.StatusChangedBy != "admin@example.com" || g.Note != "fixed by config" {
		t.Fatalf("group = %+v, want resolved with note", g)
	}
}

func TestUpdateErrorGroupStatus_Invalid(t *testing.T) {
	database := setupErrorDB(t)
	_, err := UpdateErrorGroupStatus(database, "x", "bogus", "", "", time.Now())
	if err == nil {
		t.Fatalf("expected error for invalid status")
	}
}

func TestRunErrorDetection_Spike(t *testing.T) {
	database := setupErrorDB(t)
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	// Spike: 2 nodes report the same error within the last hour.
	for _, node := range []string{"n1", "n2"} {
		seedErrAgent(t, database, node, base.Add(-time.Hour))
		applyErrorGroups(t, database, ErrorGroupWriteInput{
			AgentID: node, ReportID: 1,
			Errors: []string{"Connection timed out"}, StatusData: []string{},
			Now: base, Rules: nil, DailyLimit: 1000,
		})
	}

	res, err := RunErrorDetection(database, ErrorDetectionParams{
		Now: base.Add(30 * time.Minute), SpikeMinNodes: 2, SpikePercent: 10,
		NewWindow: 24 * time.Hour, DeploymentWindow: time.Hour, RepeatDelay: time.Hour, GracePeriod: 0,
	})
	if err != nil {
		t.Fatalf("RunErrorDetection: %v", err)
	}
	if len(res) != 1 {
		t.Fatalf("expected 1 detection result, got %d", len(res))
	}
	if !res[0].Spike || !res[0].Alerted {
		t.Fatalf("expected spike+alerted, got %+v", res[0])
	}
	if res[0].Category != "timeout_network" {
		t.Fatalf("category = %q, want timeout_network", res[0].Category)
	}
}

func TestRunErrorDetection_RepeatDelaySuppresses(t *testing.T) {
	database := setupErrorDB(t)
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	for _, node := range []string{"n1", "n2"} {
		seedErrAgent(t, database, node, base.Add(-time.Hour))
		applyErrorGroups(t, database, ErrorGroupWriteInput{
			AgentID: node, ReportID: 1,
			Errors: []string{"Connection timed out"}, StatusData: []string{},
			Now: base, Rules: nil, DailyLimit: 1000,
		})
	}

	// First pass: alerted (last_alerted_at updated).
	first, err := RunErrorDetection(database, ErrorDetectionParams{
		Now: base.Add(30 * time.Minute), SpikeMinNodes: 2, SpikePercent: 10,
		NewWindow: 24 * time.Hour, DeploymentWindow: time.Hour, RepeatDelay: time.Hour, GracePeriod: 0,
	})
	if err != nil {
		t.Fatalf("RunErrorDetection: %v", err)
	}
	if !first[0].Alerted {
		t.Fatalf("first run should alert")
	}

	// Second immediate pass (within the repeat delay): suppressed.
	second, err := RunErrorDetection(database, ErrorDetectionParams{
		Now: base.Add(31 * time.Minute), SpikeMinNodes: 2, SpikePercent: 10,
		NewWindow: 24 * time.Hour, DeploymentWindow: time.Hour, RepeatDelay: time.Hour, GracePeriod: 0,
	})
	if err != nil {
		t.Fatalf("RunErrorDetection: %v", err)
	}
	if second[0].Alerted {
		t.Fatalf("second run within repeat delay should be suppressed")
	}
	if !second[0].Suppressed {
		t.Fatalf("second run should be marked suppressed")
	}
}

func TestRunErrorDetection_AfterDeployment(t *testing.T) {
	database := setupErrorDB(t)
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	seedErrAgent(t, database, "n1", base.Add(-time.Hour))
	seedErrAgent(t, database, "n2", base.Add(-time.Hour))

	// Publishes an active configuration: name == original_name.
	if _, err := database.Exec(`INSERT INTO configuration_model (name, original_name, upload_date, uploaded_by) VALUES (?, ?, ?, ?)`, "cfg-1", "cfg-1", formatDBTime(base.Add(-time.Hour)), "admin"); err != nil {
		t.Fatalf("insert config: %v", err)
	}

	// An error ingested after publication -> first_config_version = cfg-1.
	for _, node := range []string{"n1", "n2"} {
		applyErrorGroups(t, database, ErrorGroupWriteInput{
			AgentID: node, ReportID: 1,
			Errors: []string{"Checksum mismatch"}, StatusData: []string{},
			Now: base, Rules: nil, DailyLimit: 1000,
		})
	}

	res, err := RunErrorDetection(database, ErrorDetectionParams{
		Now: base, SpikeMinNodes: 5, SpikePercent: 10,
		NewWindow: 24 * time.Hour, DeploymentWindow: 60 * time.Minute, RepeatDelay: 0, GracePeriod: 0,
	})
	if err != nil {
		t.Fatalf("RunErrorDetection: %v", err)
	}
	if len(res) != 1 {
		t.Fatalf("expected 1 detection result, got %d", len(res))
	}
	if !res[0].AfterDeployment {
		t.Fatalf("expected after_deployment, got %+v", res[0])
	}
	if res[0].FirstConfigVersion != "cfg-1" {
		t.Fatalf("first_config_version = %q, want cfg-1", res[0].FirstConfigVersion)
	}
	if res[0].Category != "checksum_download" {
		t.Fatalf("category = %q, want checksum_download", res[0].Category)
	}
}

func TestPurgeErrorOccurrences(t *testing.T) {
	database := setupErrorDB(t)
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	seedErrAgent(t, database, "n1", base.Add(-time.Hour))
	// One old occurrence (40 days ago) and one recent one.
	applyErrorGroups(t, database, ErrorGroupWriteInput{
		AgentID: "n1", ReportID: 1,
		Errors: []string{"old error"}, StatusData: []string{},
		Now: base.Add(-40 * 24 * time.Hour), Rules: nil, DailyLimit: 1000,
	})
	if _, err := database.Exec(`UPDATE error_occurrences SET first_seen = ?, last_seen = ? WHERE node_id = ?`, formatDBTime(base.Add(-40*24*time.Hour)), formatDBTime(base.Add(-40*24*time.Hour)), "n1"); err != nil {
		t.Fatalf("update occurrence age: %v", err)
	}

	removed, err := PurgeErrorOccurrences(database, "sqlite", 30)
	if err != nil {
		t.Fatalf("PurgeErrorOccurrences: %v", err)
	}
	if removed != 1 {
		t.Fatalf("purged = %d, want 1", removed)
	}
}

func TestPurgeEphemeralErrorOccurrences(t *testing.T) {
	database := setupErrorDB(t)
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	seedErrAgent(t, database, "n1", base.Add(-time.Hour))
	applyErrorGroups(t, database, ErrorGroupWriteInput{
		AgentID: "n1", ReportID: 1,
		Errors: []string{"ephemeral error"}, StatusData: []string{},
		Now: base, Rules: nil, DailyLimit: 1000,
	})
	// Deletes the agent: the occurrence becomes orphaned.
	if _, err := database.Exec(`DELETE FROM agents WHERE agent_id = ?`, "n1"); err != nil {
		t.Fatalf("delete agent: %v", err)
	}
	removed, err := PurgeEphemeralErrorOccurrences(database)
	if err != nil {
		t.Fatalf("PurgeEphemeralErrorOccurrences: %v", err)
	}
	if removed != 1 {
		t.Fatalf("purged = %d, want 1", removed)
	}
}

func TestListErrorGroupNodes(t *testing.T) {
	database := setupErrorDB(t)
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	for _, node := range []string{"n1", "n2"} {
		seedErrAgent(t, database, node, base.Add(-time.Hour))
		if _, err := database.Exec(`UPDATE agents SET node_name = ? WHERE agent_id = ?`, "node-"+node, node); err != nil {
			t.Fatalf("set node_name for %s: %v", node, err)
		}
		applyErrorGroups(t, database, ErrorGroupWriteInput{
			AgentID: node, ReportID: 1,
			Errors: []string{"shared error"}, StatusData: []string{},
			Now: base, Rules: nil, DailyLimit: 1000,
		})
	}
	groups, _ := ListErrorGroups(database, ErrorGroupFilter{})
	fp := groups[0].Fingerprint
	occ, err := ListErrorGroupNodes(database, fp, 0, 100)
	if err != nil {
		t.Fatalf("ListErrorGroupNodes: %v", err)
	}
	if len(occ) != 2 {
		t.Fatalf("expected 2 occurrences, got %d", len(occ))
	}
	// Each occurrence should carry the resolved node name (falling back to the
	// node id when no agents row matches).
	names := map[string]string{}
	for _, o := range occ {
		names[o.NodeID] = o.NodeName
	}
	if names["n1"] != "node-n1" || names["n2"] != "node-n2" {
		t.Fatalf("expected resolved node names, got %v", names)
	}
}

// TestExtractReportErrorParts_FromSchema exposes the schema helper for the db
// package tests (it is defined in internal/schema, imported here).
func TestErrorFingerprintViaSchema(t *testing.T) {
	a := schema.Fingerprint("MSFT_x", "n1", `Failed on n1 at 192.168.1.1 guid 12345678-1234-1234-1234-123456789012`)
	b := schema.Fingerprint("MSFT_x", "n2", `Failed on n2 at 10.0.0.9 guid abcdef01-2345-6789-abcd-ef0123456789`)
	if a != b {
		t.Fatalf("fingerprints differ for normalized-equivalent messages: %q vs %q", a, b)
	}
}

// TestReappearingArchivedGroupIsUnarchivedAndReopened verifies that a group
// that has been archived surfaces again (archived=0) with status "reopened" as
// soon as a report carries it again.
func TestReappearingArchivedGroupIsUnarchivedAndReopened(t *testing.T) {
	database := setupErrorDB(t)
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	seedErrAgent(t, database, "n1", base.Add(-time.Hour))

	// First occurrence.
	applyErrorGroups(t, database, ErrorGroupWriteInput{
		AgentID: "n1", ReportID: 1,
		Errors: []string{"Transient failure"}, StatusData: []string{},
		Now: base, Rules: nil, DailyLimit: 1000,
	})
	fp := fingerprintFor(t, database)

	// Archive it manually (as an admin would).
	if _, err := database.Exec(`UPDATE error_groups SET archived=1, status=? WHERE fingerprint=?`, ErrorGroupStatusResolved, fp); err != nil {
		t.Fatalf("archive group: %v", err)
	}

	// The same error reappears on a later report.
	applyErrorGroups(t, database, ErrorGroupWriteInput{
		AgentID: "n1", ReportID: 2,
		Errors: []string{"Transient failure"}, StatusData: []string{},
		Now: base.Add(time.Hour), Rules: nil, DailyLimit: 1000,
	})

	var archived bool
	var status string
	if err := database.QueryRow(`SELECT archived, status FROM error_groups WHERE fingerprint = ?`, fp).Scan(&archived, &status); err != nil {
		t.Fatalf("read group: %v", err)
	}
	if archived {
		t.Fatalf("archived = true, want false (group reappeared)")
	}
	if status != ErrorGroupStatusReopened {
		t.Fatalf("status = %q, want %q", status, ErrorGroupStatusReopened)
	}
}

// TestArchiveResolvedErrorGroups verifies that only resolved groups idle for
// more than the configured number of days are archived, while recent resolved
// and non-resolved groups are left untouched.
func TestArchiveResolvedErrorGroups(t *testing.T) {
	database := setupErrorDB(t)
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	for _, node := range []string{"n1", "n2", "n3"} {
		seedErrAgent(t, database, node, base.Add(-time.Hour))
	}

	// Old resolved group (> 30 days idle).
	applyErrorGroups(t, database, ErrorGroupWriteInput{
		AgentID: "n1", ReportID: 1,
		Errors: []string{"old resolved"}, StatusData: []string{},
		Now: base.Add(-40 * 24 * time.Hour), Rules: nil, DailyLimit: 1000,
	})
	fpOld := fingerprintForNode(t, database, "n1")
	if _, err := database.Exec(`UPDATE error_groups SET status=?, last_seen=? WHERE fingerprint=?`, ErrorGroupStatusResolved, formatDBTime(base.Add(-40*24*time.Hour)), fpOld); err != nil {
		t.Fatalf("mark old resolved: %v", err)
	}

	// Recent resolved group (< 30 days idle): must NOT be archived.
	applyErrorGroups(t, database, ErrorGroupWriteInput{
		AgentID: "n2", ReportID: 1,
		Errors: []string{"recent resolved"}, StatusData: []string{},
		Now: base.Add(-10 * 24 * time.Hour), Rules: nil, DailyLimit: 1000,
	})
	fpRecent := fingerprintForNode(t, database, "n2")
	if _, err := database.Exec(`UPDATE error_groups SET status=?, last_seen=? WHERE fingerprint=?`, ErrorGroupStatusResolved, formatDBTime(base.Add(-10*24*time.Hour)), fpRecent); err != nil {
		t.Fatalf("mark recent resolved: %v", err)
	}

	// Old OPEN group: must NOT be archived.
	applyErrorGroups(t, database, ErrorGroupWriteInput{
		AgentID: "n3", ReportID: 1,
		Errors: []string{"old open"}, StatusData: []string{},
		Now: base.Add(-40 * 24 * time.Hour), Rules: nil, DailyLimit: 1000,
	})

	archived, err := ArchiveResolvedErrorGroups(database, "sqlite", 30, base)
	if err != nil {
		t.Fatalf("ArchiveResolvedErrorGroups: %v", err)
	}
	if archived != 1 {
		t.Fatalf("archived = %d, want 1", archived)
	}

	var n int
	if err := database.QueryRow(`SELECT COUNT(*) FROM error_groups WHERE archived = 1`).Scan(&n); err != nil {
		t.Fatalf("count archived: %v", err)
	}
	if n != 1 {
		t.Fatalf("archived rows = %d, want 1", n)
	}

	// days <= 0 disables the auto-archive.
	archived, err = ArchiveResolvedErrorGroups(database, "sqlite", 0, base)
	if err != nil {
		t.Fatalf("ArchiveResolvedErrorGroups(0): %v", err)
	}
	if archived != 0 {
		t.Fatalf("archived with days=0 = %d, want 0", archived)
	}
}

// fingerprintFor returns the fingerprint of the first group in the database.
func fingerprintFor(t *testing.T, database *sql.DB) string {
	t.Helper()
	var fp string
	if err := database.QueryRow(`SELECT fingerprint FROM error_groups LIMIT 1`).Scan(&fp); err != nil {
		t.Fatalf("resolve fingerprint: %v", err)
	}
	return fp
}

// fingerprintForNode returns the fingerprint of the group created for a node.
func fingerprintForNode(t *testing.T, database *sql.DB, node string) string {
	t.Helper()
	var fp string
	if err := database.QueryRow(`SELECT fingerprint FROM error_occurrences WHERE node_id = ? LIMIT 1`, node).Scan(&fp); err != nil {
		t.Fatalf("resolve fingerprint for node %s: %v", node, err)
	}
	return fp
}
