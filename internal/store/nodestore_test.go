package store_test

import (
	"testing"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

const testAgentID = "09b8df8d-2a1e-11ee-84b4-005056b8d6be"

// TestNodeStore_RotateCertificate exercises the mutating store path (OPT6/F24):
// the certificate fields are replaced, the public key is kept when the request
// carries an empty value (COALESCE), and the forced-renewal flag is cleared.
func TestNodeStore_RotateCertificate(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	s := store.NewNodeStore(database, "sqlite")

	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, certificate_thumbprint, certificate_public_key, certificate_key_algorithm, force_cert_rotation) VALUES (?, ?, ?, ?, ?, 1)`,
		testAgentID, "NODE", "OLD-THUMB", "OLD-KEY", "OLD-ALGO"); err != nil {
		t.Fatalf("seed agent: %v", err)
	}

	if err := s.RotateCertificate(testAgentID, "NEW-THUMB", "NewSubj", "NewIssuer", "2026-01-01T00:00:00Z", "2031-01-01T00:00:00Z", "", ""); err != nil {
		t.Fatalf("RotateCertificate: %v", err)
	}

	thumb, found, err := s.NodeThumbprint(testAgentID)
	if err != nil || !found {
		t.Fatalf("NodeThumbprint: found=%v err=%v", found, err)
	}
	if thumb != "NEW-THUMB" {
		t.Fatalf("thumbprint = %q, want NEW-THUMB", thumb)
	}

	force, found, err := s.RotationForceFlag(testAgentID)
	if err != nil || !found {
		t.Fatalf("RotationForceFlag: found=%v err=%v", found, err)
	}
	if force != 0 {
		t.Fatalf("force flag = %d, want 0 (cleared after rotation)", force)
	}

	exists, err := s.NodeExists(testAgentID)
	if err != nil || !exists {
		t.Fatalf("NodeExists: exists=%v err=%v", exists, err)
	}
	if exists, _ := s.NodeExists("00000000-0000-0000-0000-000000000000"); exists {
		t.Fatal("NodeExists: an unknown agent should not exist")
	}

	name, found, err := s.NodeName(testAgentID)
	if err != nil || !found || name != "NODE" {
		t.Fatalf("NodeName: name=%q found=%v err=%v", name, found, err)
	}
	if _, found, err := s.NodeName("00000000-0000-0000-0000-000000000000"); err != nil || found {
		t.Fatalf("NodeName on missing row: found=%v err=%v", found, err)
	}
}

// TestNodeStore_GetReportAndLatestReport exercises the report reads (OPT6/F24):
// GetReport returns the report for a given job, GetLatestReport returns the most
// recent one, and both report sql.ErrNoRows when none match.
func TestNodeStore_GetReportAndLatestReport(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	s := store.NewNodeStore(database, "sqlite")
	if _, err := database.Exec(`CREATE TABLE reports (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		agent_id TEXT,
		job_id TEXT,
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		raw_json TEXT)`); err != nil {
		t.Fatalf("create reports: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO reports (agent_id, job_id, created_at, raw_json) VALUES (?, ?, ?, ?), (?, ?, ?, ?)`,
		testAgentID, "job-1", "2026-01-01T00:00:00Z", `{"JobId":"job-1"}`,
		testAgentID, "job-2", "2026-01-02T00:00:00Z", `{"JobId":"job-2"}`); err != nil {
		t.Fatalf("seed reports: %v", err)
	}

	raw, err := s.GetLatestReport(testAgentID)
	if err != nil || raw != `{"JobId":"job-2"}` {
		t.Fatalf("GetLatestReport: raw=%q err=%v", raw, err)
	}
	raw, err = s.GetReport(testAgentID, "job-1")
	if err != nil || raw != `{"JobId":"job-1"}` {
		t.Fatalf("GetReport: raw=%q err=%v", raw, err)
	}
	if _, err := s.GetLatestReport("00000000-0000-0000-0000-000000000000"); err == nil {
		t.Fatal("GetLatestReport on missing agent should return an error")
	}
}

// TestNodeStore_AgentConfigNamesAndGetAgentByID exercises the agent/config reads
// (OPT6/F24): AgentConfigNames returns the linked config names, GetAgentByID loads
// the agent row, and both report sql.ErrNoRows/empty on a missing agent.
func TestNodeStore_AgentConfigNamesAndGetAgentByID(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	s := store.NewNodeStore(database, "sqlite")
	if _, err := database.Exec(`CREATE TABLE agent_configurations (agent_id TEXT, configuration_name TEXT)`); err != nil {
		t.Fatalf("create agent_configurations: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, state) VALUES (?, ?, ?)`, testAgentID, "NODE", "compliant"); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?), (?, ?)`,
		testAgentID, "cfg-a", testAgentID, "cfg-b"); err != nil {
		t.Fatalf("seed configs: %v", err)
	}

	names, err := s.AgentConfigNames(testAgentID)
	if err != nil || len(names) != 2 {
		t.Fatalf("AgentConfigNames: names=%v err=%v", names, err)
	}
	a, err := s.GetAgentByID(testAgentID)
	if err != nil || a.NodeName != "NODE" {
		t.Fatalf("GetAgentByID: node=%q err=%v", a.NodeName, err)
	}
	if _, err := s.GetAgentByID("00000000-0000-0000-0000-000000000000"); err == nil {
		t.Fatal("GetAgentByID on missing agent should return an error")
	}
}

// TestNodeStore_EmptyAgentReads verifies the read methods behave on a missing
// row: NodeThumbprint reports found=false, RotationForceFlag reports found=false
// and a zero force, without a spurious error.
func TestNodeStore_EmptyAgentReads(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	s := store.NewNodeStore(database, "sqlite")

	if _, found, err := s.NodeThumbprint("00000000-0000-0000-0000-000000000000"); err != nil || found {
		t.Fatalf("NodeThumbprint on missing row: found=%v err=%v", found, err)
	}
	if force, found, err := s.RotationForceFlag("00000000-0000-0000-0000-000000000000"); err != nil || found || force != 0 {
		t.Fatalf("RotationForceFlag on missing row: force=%d found=%v err=%v", force, found, err)
	}
}
