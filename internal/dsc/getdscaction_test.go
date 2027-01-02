package dsc

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// TestGetDscAction_MaintenanceFreeze verifies the "gel strict": a node in
// maintenance always receives NodeStatus=OK (never GetConfiguration), whatever
// the checksum it reports, so it keeps its current config and is never assigned
// a new/updated one.
func TestGetDscAction_MaintenanceFreeze(t *testing.T) {
	database := testutil.SetupReregDB(t)
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, state, maintenance) VALUES (?, ?, ?, 1)`,
		"agent-maint", "node-maint", "compliant"); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`,
		"agent-maint", "node-maint"); err != nil {
		t.Fatalf("seed config: %v", err)
	}

	// A wrong checksum would normally force a re-pull; in maintenance the node
	// must still be told OK.
	body := `{"ClientStatus":[{"ConfigurationName":"node-maint","Checksum":"WRONG","ChecksumAlgorithm":"SHA-256"}]}`
	req := httptest.NewRequest(http.MethodPost, "/PSDSCPullServer.svc/agent-maint/GetDscAction", strings.NewReader(body))
	w := httptest.NewRecorder()
	GetDscActionNodeHandlerWithId(store.NewNodeStore(database, ""), w, req, "agent-maint")

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body=%s)", w.Code, w.Body.String())
	}
	var resp schema.DscActionResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode GetDscAction response: %v", err)
	}
	if resp.NodeStatus != "OK" {
		t.Fatalf("expected NodeStatus 'OK' while in maintenance, got %q", resp.NodeStatus)
	}
	for _, d := range resp.Details {
		if d.Status != "OK" {
			t.Fatalf("expected detail status 'OK' while in maintenance, got %q", d.Status)
		}
	}
}

// TestGetDscAction_QuarantineFreeze verifies the R3 quarantine policy end-to-end
// at the pull handler: a node with no tag (quarantined) is told NodeStatus=OK
// (never GetConfiguration), whatever checksum it reports, so it is never served
// a MOF. This holds even when the rollout master switch is off (quarantine is a
// serving/membership policy, not a rollout-gate policy).
func TestGetDscAction_QuarantineFreeze(t *testing.T) {
	database := testutil.SetupReregDB(t)
	// F2 — the quarantine switch must be ON for a quarantined node to be frozen
	// (testutil.SetupReregDB's dsc_settings predates the quarantine_enabled column).
	testutil.MustExec(t, database, `ALTER TABLE dsc_settings ADD COLUMN quarantine_enabled INTEGER NOT NULL DEFAULT 1`)
	testutil.MustExec(t, database, `UPDATE dsc_settings SET quarantine_enabled = 1 WHERE id = 1`)
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, state) VALUES (?, ?, ?)`,
		"agent-quar", "node-quar", "compliant"); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	// R3 — a newly-registered node has no tag, so registration quarantines it.
	if err := store.SetAgentQuarantine(database, "agent-quar", true); err != nil {
		t.Fatalf("SetAgentQuarantine: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`,
		"agent-quar", "node-quar"); err != nil {
		t.Fatalf("seed config: %v", err)
	}

	// A wrong checksum would normally force a re-pull; a quarantined node must
	// still be told OK.
	body := `{"ClientStatus":[{"ConfigurationName":"node-quar","Checksum":"WRONG","ChecksumAlgorithm":"SHA-256"}]}`
	req := httptest.NewRequest(http.MethodPost, "/PSDSCPullServer.svc/agent-quar/GetDscAction", strings.NewReader(body))
	w := httptest.NewRecorder()
	GetDscActionNodeHandlerWithId(store.NewNodeStore(database, ""), w, req, "agent-quar")

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body=%s)", w.Code, w.Body.String())
	}
	var resp schema.DscActionResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode GetDscAction response: %v", err)
	}
	if resp.NodeStatus != "OK" {
		t.Fatalf("expected NodeStatus 'OK' for a quarantined node, got %q", resp.NodeStatus)
	}
	for _, d := range resp.Details {
		if d.Status != "OK" {
			t.Fatalf("expected detail status 'OK' for a quarantined node, got %q", d.Status)
		}
	}
}
