package dsc

import (
	"database/sql"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// sendreportDB creates the tables SendReportHandler touches (agents + reports +
// dsc_settings) and injects the shared DB with client-certificate validation
// disabled, so the CertToNode binding does not gate the tests: this suite only
// exercises the job_id ownership policy (GHSA-j7jm-8j59-cf2x).
func sendreportDB(t *testing.T) *sql.DB {
	t.Helper()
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
		raw_json TEXT,
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
	)`)
	testutil.MustExec(t, database, `CREATE TABLE dsc_settings (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		certificate_rotation_enabled INTEGER NOT NULL DEFAULT 0,
		certificate_renewal_days INTEGER NOT NULL DEFAULT 30,
		legacy_imported INTEGER NOT NULL DEFAULT 0,
		reregistration_mode TEXT NOT NULL DEFAULT 'deny',
		ephemeral_reregistration_mode TEXT NOT NULL DEFAULT 'approval',
		default_persistent INTEGER NOT NULL DEFAULT 1,
		persistent_name_regex TEXT NULL,
		non_persistent_name_regex TEXT NULL,
		registration_validation_mode TEXT NOT NULL DEFAULT 'strict',
		group_deployment_enabled INTEGER NOT NULL DEFAULT 0,
		updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`)
	testutil.MustExec(t, database, `INSERT OR IGNORE INTO dsc_settings (id, certificate_rotation_enabled, certificate_renewal_days, legacy_imported) VALUES (1, 0, 30, 1)`)

	// Two distinct nodes A and B.
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, state) VALUES (?, ?, ?)`,
		"aaaaaaaa-1111-2222-3333-444444444444", "NODE-A", "compliant")
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, state) VALUES (?, ?, ?)`,
		"BBBBBBBB-1111-2222-3333-444444444444", "NODE-B", "compliant")

	return database
}

// sendReportRequest builds the DSC SendReport request for the given node and
// report body.
func sendReportRequest(agentID, jobID, status string) *http.Request {
	body := `{"JobId":"` + jobID + `","Status":"` + status + `","ReportFormatVersion":"2.0","RebootRequested":false}`
	req := httptest.NewRequest(http.MethodPost,
		"/PSDSCPullServer.svc/Nodes(AgentId='"+agentID+"')/SendReport",
		strings.NewReader(body))
	req.SetPathValue("node", "Nodes(AgentId='"+agentID+"')")
	return req
}

// TestSendReport_OtherNodeCannotClaimJobID verifies the fix: a node sending a
// report whose job_id belongs to another node must not overwrite or re-attribute
// that report. The request is rolled back and node A's report is untouched.
func TestSendReport_OtherNodeCannotClaimJobID(t *testing.T) {
	database := sendreportDB(t)

	const jobID = "99999999-1111-2222-3333-444444444444"
	const agentA = "aaaaaaaa-1111-2222-3333-444444444444"
	const agentB = "BBBBBBBB-1111-2222-3333-444444444444"

	// Node A owns a report for this job_id.
	testutil.MustExec(t, database, `INSERT INTO reports (agent_id, job_id, status, raw_json) VALUES (?, ?, ?, ?)`,
		agentA, jobID, "Success", `{"JobId":"`+jobID+`","Status":"Success"}`)

	// Node B tries to reuse A's job_id.
	rec := httptest.NewRecorder()
	SendReportHandler(database)(rec, sendReportRequest(agentB, jobID, "Failure"))

	// The handler always answers 200; the refusal is a rollback, so the DB is
	// authoritative here.
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	// A's report must be unchanged: still owned by A, still the original content.
	var owner, status, raw string
	if err := database.QueryRow(`SELECT agent_id, status, raw_json FROM reports WHERE job_id = ?`, jobID).
		Scan(&owner, &status, &raw); err != nil {
		t.Fatalf("query report: %v", err)
	}
	if owner != agentA {
		t.Fatalf("job_id %s was re-attributed to %q, want %q", jobID, owner, agentA)
	}
	if status != "Success" || !strings.Contains(raw, `"Status":"Success"`) {
		t.Fatalf("node B overwrote A's report content: status=%q raw=%q", status, raw)
	}

	// B must not have created its own report row either (the server stores the
	// canonical, lower-case id).
	var count int
	if err := database.QueryRow(`SELECT COUNT(*) FROM reports WHERE agent_id = ? AND job_id = ?`, strings.ToLower(agentB), jobID).Scan(&count); err != nil {
		t.Fatalf("count B reports: %v", err)
	}
	if count != 0 {
		t.Fatalf("node B must not create a report with A's job_id, got %d row(s)", count)
	}
}

// TestSendReport_SameNodeReSendUpdatesOwnReport verifies the legitimate flow is
// preserved: a node re-sending its own job_id updates only its own report.
func TestSendReport_SameNodeReSendUpdatesOwnReport(t *testing.T) {
	database := sendreportDB(t)

	const jobID = "88888888-1111-2222-3333-444444444444"
	const agentA = "aaaaaaaa-1111-2222-3333-444444444444"

	testutil.MustExec(t, database, `INSERT INTO reports (agent_id, job_id, status, raw_json) VALUES (?, ?, ?, ?)`,
		agentA, jobID, "Success", `{"JobId":"`+jobID+`","Status":"Success"}`)

	rec := httptest.NewRecorder()
	SendReportHandler(database)(rec, sendReportRequest(agentA, jobID, "Failure"))

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	var owner, status, raw string
	if err := database.QueryRow(`SELECT agent_id, status, raw_json FROM reports WHERE job_id = ?`, jobID).
		Scan(&owner, &status, &raw); err != nil {
		t.Fatalf("query report: %v", err)
	}
	if owner != agentA {
		t.Fatalf("owner changed to %q, want %q", owner, agentA)
	}
	if !strings.Contains(raw, `"Status":"Failure"`) {
		t.Fatalf("expected the re-sent content to be persisted, raw=%q", raw)
	}
	if !strings.Contains(raw, `"JobId":"`+jobID+`"`) {
		t.Fatalf("re-send must keep the original job_id, raw=%q", raw)
	}

	// Still exactly one report for that job (no duplicate insert).
	var count int
	if err := database.QueryRow(`SELECT COUNT(*) FROM reports WHERE job_id = ?`, jobID).Scan(&count); err != nil {
		t.Fatalf("count reports: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected exactly 1 report for job_id, got %d", count)
	}
}

// A node without a linked configuration: the report must not need a second connection
// while its transaction is open. With a single one it would wait for ever, as it does
// on SQL Server for the locked row.
func TestSendReport_UnlinkedNodeUsesItsTransaction(t *testing.T) {
	database := testutil.SetupReregServerDB(t)
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name) VALUES ('aaaaaaaa-1111-2222-3333-444444444444', 'NODE-A')`)
	database.SetMaxOpenConns(1)
	const node = "aaaaaaaa-1111-2222-3333-444444444444"
	body := `{"JobId":"j-unlinked","Status":"Success","ReportFormatVersion":"2.0","StatusData":["{\"MetaData\":\"x\",\"CurrentChecksum\":\"ABC\"}"]}`
	req := httptest.NewRequest(http.MethodPost, "/PSDSCPullServer.svc/Nodes(AgentId='"+node+"')/SendReport", strings.NewReader(body))
	req.SetPathValue("node", "Nodes(AgentId='"+node+"')")
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { defer close(done); SendReportHandler(database)(rec, req) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the report waits for its own transaction")
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
}
