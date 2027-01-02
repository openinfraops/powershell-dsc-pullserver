package api

import (
	"encoding/json"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestAgentReportsList_KeepsSuccessReports reproduces the node report list
// against the real reports schema. The list must contain ONLY reports with
// mof_applied=1: routine consistency checks (mof=0) and noise reports whose
// only errors are generic placeholders (DSCEngine/"Unknown", also mof=0) are
// hidden, while mof_applied=1 reports (even with a NULL reboot_requested) stay.
func TestAgentReportsList_KeepsSuccessReports(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	testutil.InjectShared(t, database, false)

	testutil.MustExec(t, database, `CREATE TABLE reports (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		agent_id TEXT,
		job_id TEXT,
		report_format_version TEXT,
		operation_type TEXT,
		refresh_mode TEXT,
		status TEXT,
		start_time TEXT,
		end_time TEXT,
		reboot_requested TEXT,
		errors TEXT,
		status_data TEXT,
		additional_data TEXT,
		mof_applied INTEGER DEFAULT 0,
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		raw_json TEXT
	)`)

	const agentID = "4A4DB1D3-EDD8-11F1-8F21-005056B859C8"

	testutil.MustExec(t, database, `INSERT INTO reports (agent_id, job_id, operation_type, mof_applied, status, errors, status_data, reboot_requested, created_at)
		VALUES (?, ?, 'Consistency', 1, 'Success', '[]', '[]', '0', '2026-12-06 12:11:10')`, agentID, "1ed8c3e0-f16e-11f1-8f21-005056b859c8")
	testutil.MustExec(t, database, `INSERT INTO reports (agent_id, job_id, operation_type, mof_applied, status, errors, status_data, reboot_requested, created_at)
		VALUES (?, ?, 'Consistency', 1, 'Success', '[]', '[]', '0', '2026-12-06 12:11:37')`, agentID, "2f08205d-f16e-11f1-8f21-005056b859c8")
	// Noise: errors present but all generic placeholder -> must be hidden.
	testutil.MustExec(t, database, `INSERT INTO reports (agent_id, job_id, operation_type, mof_applied, status, errors, status_data, reboot_requested, created_at)
		VALUES (?, ?, '', 0, '', '[{"Locale":"Unknown","ErrorCode":"0","ErrorMessage":"Unknown","ResourceId":"DSCEngine","ErrorSource":"DSCEngine"}]', '[]', '0', '2026-12-11 11:00:00')`, agentID, "9de74ec9-f55a-11f1-be13-005056b8fd3e")
	// Routine consistency, no errors -> must stay visible.
	testutil.MustExec(t, database, `INSERT INTO reports (agent_id, job_id, operation_type, mof_applied, status, errors, status_data, reboot_requested, created_at)
		VALUES (?, ?, 'Consistency', 0, '', '[]', '[]', '0', '2026-12-11 11:30:00')`, agentID, "7c94036b-f55a-11f1-be13-005056b8fd3e")
	// NULL reboot_requested must NOT drop the report (regression for the
	// silent-scan bug that made lists appear empty).
	testutil.MustExec(t, database, `INSERT INTO reports (agent_id, job_id, operation_type, mof_applied, status, errors, status_data, reboot_requested, created_at)
		VALUES (?, ?, 'Consistency', 1, 'Success', '[]', '[]', NULL, '2026-12-11 11:40:00')`, agentID, "00000000-0000-0000-0000-000000000001")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/agents/"+agentID+"/reports", nil)
	req.SetPathValue("id", agentID)
	rec := httptest.NewRecorder()
	AgentReportsListHandler(database)(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	var reports []map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &reports); err != nil {
		t.Fatalf("bad JSON: %v (%s)", err, rec.Body.String())
	}
	// Routine consistency (mof_applied=0) and the noise report (mof_applied=0)
	// are now both hidden; only the 3 mof_applied=1 reports are visible.
	if len(reports) != 3 {
		t.Fatalf("expected 3 visible reports (2 Success + 1 NULL reboot, all mof_applied=1), got %d: %s", len(reports), rec.Body.String())
	}
	// The noise report (9de74ec9) and the routine consistency report
	// (7c94036b) must not be present.
	for _, r := range reports {
		if r["job_id"] == "9de74ec9-f55a-11f1-be13-005056b8fd3e" || r["job_id"] == "7c94036b-f55a-11f1-be13-005056b8fd3e" {
			t.Fatalf("mof_applied=0 report should have been hidden: %s", rec.Body.String())
		}
	}
}
