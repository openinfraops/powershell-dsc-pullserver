package api

import (
	"bytes"
	"context"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/testutil"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestSetAgentMaintenanceHandler verifies the admin API: entering maintenance
// requires a reason, records it, and writes an audit entry; exiting clears it.
func TestSetAgentMaintenanceHandler(t *testing.T) {
	database := testutil.SetupReregDB(t)
	token := testutil.SeedAPIToken(t, database, "admin")
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", false, nil)

	// Entering maintenance without a reason is rejected.
	req := httptest.NewRequest(http.MethodPut, "/api/v1/agents/agent-1/maintenance", bytes.NewReader([]byte(`{"maintenance": true}`)))
	req.SetPathValue("id", "agent-1")
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	w := httptest.NewRecorder()
	SetAgentMaintenanceHandler(database)(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 without reason, got %d (body=%s)", w.Code, w.Body.String())
	}

	// Entering maintenance with a reason succeeds.
	req = httptest.NewRequest(http.MethodPut, "/api/v1/agents/agent-1/maintenance", bytes.NewReader([]byte(`{"maintenance": true, "reason": "Windows patching window"}`)))
	req.SetPathValue("id", "agent-1")
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	w = httptest.NewRecorder()
	SetAgentMaintenanceHandler(database)(w, req)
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
	if n := testutil.CountAuditAction(t, database, "agent.maintenance.enter"); n != 1 {
		t.Fatalf("expected 1 maintenance.enter audit, got %d", n)
	}

	// Exiting maintenance clears it and audits.
	req = httptest.NewRequest(http.MethodPut, "/api/v1/agents/agent-1/maintenance", bytes.NewReader([]byte(`{"maintenance": false}`)))
	req.SetPathValue("id", "agent-1")
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	w = httptest.NewRecorder()
	SetAgentMaintenanceHandler(database)(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on exit maintenance, got %d (body=%s)", w.Code, w.Body.String())
	}
	if err := database.QueryRow(`SELECT maintenance FROM agents WHERE agent_id = ?`, "agent-1").Scan(&maintenance); err != nil {
		t.Fatalf("read maintenance after exit: %v", err)
	}
	if maintenance != 0 {
		t.Fatalf("expected maintenance=0 after exit, got %d", maintenance)
	}
	if n := testutil.CountAuditAction(t, database, "agent.maintenance.exit"); n != 1 {
		t.Fatalf("expected 1 maintenance.exit audit, got %d", n)
	}
}
