package api

import (
	"encoding/csv"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// TestNeutralCSVFormula verifies the formula-injection neutralizer: a cell
// beginning with a spreadsheet formula character (=, +, -, @, tab, newline) is
// prefixed with a single quote, while normal values are untouched.
func TestNeutralCSVFormula(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", ""},
		{"plain-node", "plain-node"},
		{"node-01", "node-01"},
		{"=1+1", "'=1+1"},
		{"+SUM(A1)", "'+SUM(A1)"},
		{"-2+3", "'-2+3"},
		{"@cmd", "'@cmd"},
		{"\tcmd", "'\tcmd"},
		{"\ncmd", "'\ncmd"},
	}
	for _, c := range cases {
		if got := neutralCSVFormula(c.in); got != c.want {
			t.Fatalf("neutralCSVFormula(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// parseCSVBody strips the UTF-8 BOM and parses the CSV response body.
func parseCSVBody(t *testing.T, body string) [][]string {
	t.Helper()
	body = strings.TrimPrefix(body, "\xEF\xBB\xBF")
	r := csv.NewReader(strings.NewReader(body))
	records, err := r.ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v", err)
	}
	return records
}

// TestExportAgentsCSV_NeutralizesNodeName verifies a node_name supplied by a
// node and starting with a formula character is exported neutralized (prefix
// quote), so opening the CSV cannot run it as a spreadsheet formula.
func TestExportAgentsCSV_NeutralizesNodeName(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	testutil.InjectShared(t, database, false)
	config.Current.Database.Driver = "sqlite"
	token := testutil.SeedAPIToken(t, database, "admin")

	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, state) VALUES (?, ?, ?)`,
		"AAAAAAAA-1111-2222-3333-444444444444", "=1+1", "compliant")
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, state) VALUES (?, ?, ?)`,
		"BBBBBBBB-1111-2222-3333-444444444444", "-2+3", "compliant")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/agents/export", nil)
	req.Header.Set("Authorization", "Token "+token)
	rec := httptest.NewRecorder()
	ExportAgentsCSVHandler(database)(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	records := parseCSVBody(t, rec.Body.String())
	if len(records) < 3 {
		t.Fatalf("expected header + 2 rows, got %d records", len(records))
	}

	// node_name is column 0.
	seen := map[string]bool{}
	for _, row := range records[1:] {
		if len(row) == 0 {
			continue
		}
		seen[row[0]] = true
	}
	if !seen["'=1+1"] {
		t.Fatalf("node name '=1+1' was not neutralized; rows: %v", seen)
	}
	if !seen["'-2+3"] {
		t.Fatalf("node name '-2+3' was not neutralized; rows: %v", seen)
	}
	// The dangerous values must never appear as a bare, formula-triggering cell
	// (only their neutralized, quote-prefixed form may be present).
	if seen["=1+1"] || seen["-2+3"] {
		t.Fatalf("a dangerous node name was exported unneutralized: %v", seen)
	}
}

// TestExportReportsCSV_NeutralizesReportFields verifies node-supplied report
// fields (job_id, status, operation_type) are neutralized in the reports export.
func TestExportReportsCSV_NeutralizesReportFields(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	testutil.InjectShared(t, database, false)

	testutil.MustExec(t, database, `CREATE TABLE reports (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		agent_id TEXT,
		job_id TEXT,
		created_at TEXT,
		status TEXT,
		operation_type TEXT,
		mof_applied INTEGER DEFAULT 0,
		start_time TEXT,
		end_time TEXT
	)`)
	testutil.MustExec(t, database, `INSERT INTO reports (agent_id, job_id, created_at, status, operation_type, mof_applied, start_time, end_time)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		"AAAAAAAA-1111-2222-3333-444444444444", "@evil", "2026-01-01", "=1+1", "+SUM(A1)", 1, "", "")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/agents/AAAAAAAA-1111-2222-3333-444444444444/reports/export", nil)
	req.SetPathValue("id", "AAAAAAAA-1111-2222-3333-444444444444")
	rec := httptest.NewRecorder()
	ExportAgentReportsCSVHandler(database)(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	records := parseCSVBody(t, rec.Body.String())
	if len(records) < 2 {
		t.Fatalf("expected header + 1 row, got %d records", len(records))
	}
	row := records[1]
	// Columns: job_id, created_at, status, operation_type, mof_applied, start_time, end_time.
	if len(row) < 4 {
		t.Fatalf("unexpected row width: %v", row)
	}
	if row[0] != "'@evil" {
		t.Fatalf("job_id not neutralized: %q", row[0])
	}
	if row[2] != "'=1+1" {
		t.Fatalf("status not neutralized: %q", row[2])
	}
	if row[3] != "'+SUM(A1)" {
		t.Fatalf("operation_type not neutralized: %q", row[3])
	}
	// mof_applied is exported as an integer ("0"/"1"). The handler reads it via
	// CAST(mof_applied AS INT) so it scans into an int on both SQLite (INTEGER)
	// and SQL Server (BIT); if that scan/CAST regressed the row would be skipped
	// and this value would be empty.
	if row[4] != "1" {
		t.Fatalf("mof_applied exported = %q, want \"1\"", row[4])
	}
}

// TestExportAgentsCSV_NonAdminForbidden verifies that a non-admin authenticated
// user is refused (403) on the node CSV export, which is reserved for
// administrators.
func TestExportAgentsCSV_NonAdminForbidden(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	testutil.InjectShared(t, database, false)
	config.Current.Database.Driver = "sqlite"
	token := testutil.SeedAPIToken(t, database, "user")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/agents/export", nil)
	req.Header.Set("Authorization", "Token "+token)
	rec := httptest.NewRecorder()
	ExportAgentsCSVHandler(database)(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for a non-admin, got %d (body: %s)", rec.Code, rec.Body.String())
	}
}
