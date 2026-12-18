package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
)

// TestGetDscAction_MaintenanceFreeze verifies the "gel strict": a node in
// maintenance always receives NodeStatus=OK (never GetConfiguration), whatever
// the checksum it reports, so it keeps its current config and is never assigned
// a new/updated one.
func TestGetDscAction_MaintenanceFreeze(t *testing.T) {
	database := setupReregDB(t)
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
	GetDscActionNodeHandlerWithId(w, req, "agent-maint")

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
	database := setupReregDB(t)
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, state) VALUES (?, ?, ?)`,
		"agent-quar", "node-quar", "compliant"); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	// R3 — a newly-registered node has no tag, so registration quarantines it.
	if err := db.SetAgentQuarantine(database, "agent-quar", true); err != nil {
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
	GetDscActionNodeHandlerWithId(w, req, "agent-quar")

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

// TestSetAgentMaintenanceHandler verifies the admin API: entering maintenance
// requires a reason, records it, and writes an audit entry; exiting clears it.
func TestSetAgentMaintenanceHandler(t *testing.T) {
	database := setupReregDB(t)
	token := seedAPIToken(t, database, "admin")
	seedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", false, nil)

	// Entering maintenance without a reason is rejected.
	req := httptest.NewRequest(http.MethodPut, "/api/v1/agents/agent-1/maintenance", bytes.NewReader([]byte(`{"maintenance": true}`)))
	req.SetPathValue("id", "agent-1")
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	w := httptest.NewRecorder()
	SetAgentMaintenanceHandler(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 without reason, got %d (body=%s)", w.Code, w.Body.String())
	}

	// Entering maintenance with a reason succeeds.
	req = httptest.NewRequest(http.MethodPut, "/api/v1/agents/agent-1/maintenance", bytes.NewReader([]byte(`{"maintenance": true, "reason": "Windows patching window"}`)))
	req.SetPathValue("id", "agent-1")
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	w = httptest.NewRecorder()
	SetAgentMaintenanceHandler(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on enter maintenance, got %d (body=%s)", w.Code, w.Body.String())
	}
	var maintenance int
	var reason string
	if err := database.QueryRow(`SELECT maintenance, maintenance_reason FROM agents WHERE agent_id = ?`, "agent-1").Scan(&maintenance, &reason); err != nil {
		t.Fatalf("read maintenance: %v", err)
	}
	if maintenance != 1 || reason != "Windows patching window" {
		t.Fatalf("expected maintenance=1 reason=%q, got maintenance=%d reason=%q", reason, maintenance, reason)
	}
	if n := countAuditAction(t, database, "agent.maintenance.enter"); n != 1 {
		t.Fatalf("expected 1 maintenance.enter audit, got %d", n)
	}

	// Exiting maintenance clears it and audits.
	req = httptest.NewRequest(http.MethodPut, "/api/v1/agents/agent-1/maintenance", bytes.NewReader([]byte(`{"maintenance": false}`)))
	req.SetPathValue("id", "agent-1")
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	w = httptest.NewRecorder()
	SetAgentMaintenanceHandler(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on exit maintenance, got %d (body=%s)", w.Code, w.Body.String())
	}
	if err := database.QueryRow(`SELECT maintenance FROM agents WHERE agent_id = ?`, "agent-1").Scan(&maintenance); err != nil {
		t.Fatalf("read maintenance after exit: %v", err)
	}
	if maintenance != 0 {
		t.Fatalf("expected maintenance=0 after exit, got %d", maintenance)
	}
	if n := countAuditAction(t, database, "agent.maintenance.exit"); n != 1 {
		t.Fatalf("expected 1 maintenance.exit audit, got %d", n)
	}
}
