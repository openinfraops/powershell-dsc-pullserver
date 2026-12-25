package dsc_test

import (
	"bytes"
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/api"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/testutil"
)

// Force the re-registration policy mode of an existing dsc_settings row to a
// given value. Kept here (external test package) because the in-package helpers
// of the dsc domain tests are not exported.
func setReregModeExternal(t *testing.T, database *sql.DB, mode string) {
	t.Helper()
	if _, err := database.Exec(`UPDATE dsc_settings SET reregistration_mode = ? WHERE id = 1`, mode); err != nil {
		t.Fatalf("set reregistration_mode=%s: %v", mode, err)
	}
}

// --- Integration: admin API (#87) ---

func TestAdminSetPersistentHandler(t *testing.T) {
	database := testutil.SetupReregDB(t)
	token := testutil.SeedAPIToken(t, database, "admin")
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", false, nil)

	req := httptest.NewRequest(http.MethodPut, "/api/v1/agents/agent-1/persistent", bytes.NewReader([]byte(`{"persistent": true}`)))
	req.SetPathValue("id", "agent-1")
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	w := httptest.NewRecorder()
	api.SetAgentPersistentHandler(database)(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on set persistent, got %d (body=%s)", w.Code, w.Body.String())
	}
	var persistent int
	if err := database.QueryRow(`SELECT persistent FROM agents WHERE agent_id = ?`, "agent-1").Scan(&persistent); err != nil {
		t.Fatalf("read persistent: %v", err)
	}
	if persistent != 1 {
		t.Fatalf("expected persistent=1, got %d", persistent)
	}
	if n := testutil.CountAuditAction(t, database, "agent.persistent"); n != 1 {
		t.Fatalf("expected 1 persistent audit, got %d", n)
	}
}

func TestAdminApproveReregistrationHandler(t *testing.T) {
	database := testutil.SetupReregServerDB(t)
	token := testutil.SeedAPIToken(t, database, "admin")
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "NEW", "pending_reregistration", true, nil)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/agent-1/approve-reregistration", nil)
	req.SetPathValue("id", "agent-1")
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	w := httptest.NewRecorder()
	api.ApproveReregistrationHandler(database)(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on approve re-registration, got %d (body=%s)", w.Code, w.Body.String())
	}
	var state string
	if err := database.QueryRow(`SELECT state FROM agents WHERE agent_id = ?`, "agent-1").Scan(&state); err != nil {
		t.Fatalf("read state: %v", err)
	}
	if state != "pending_apply" {
		t.Fatalf("expected state pending_apply after approval, got %q", state)
	}
	if n := testutil.CountAuditAction(t, database, "agent.approve_reregistration"); n != 1 {
		t.Fatalf("expected 1 approve audit, got %d", n)
	}
}

func TestAdminSetReregWindowHandler(t *testing.T) {
	database := testutil.SetupReregDB(t)
	token := testutil.SeedAPIToken(t, database, "admin")
	// The window is only honored in "window" mode: the handler refuses to open
	// one under any other mode (which would silently have no effect).
	setReregModeExternal(t, database, "window")
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, nil)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/agent-1/reregistration-window", bytes.NewReader([]byte(`{"hours": 4}`)))
	req.SetPathValue("id", "agent-1")
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	w := httptest.NewRecorder()
	api.SetReregistrationWindowHandler(database)(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on set window, got %d (body=%s)", w.Code, w.Body.String())
	}
	var window sql.NullString
	if err := database.QueryRow(`SELECT reregistration_window_until FROM agents WHERE agent_id = ?`, "agent-1").Scan(&window); err != nil {
		t.Fatalf("read window: %v", err)
	}
	if !window.Valid || window.String == "" {
		t.Fatalf("expected a window to be set, got %q", window.String)
	}
	if n := testutil.CountAuditAction(t, database, "agent.reregistration_window"); n != 1 {
		t.Fatalf("expected 1 window audit, got %d", n)
	}
}

func TestAdminSetReregWindowHandler_RefusedOutsideWindowMode(t *testing.T) {
	database := testutil.SetupReregDB(t)
	token := testutil.SeedAPIToken(t, database, "admin")
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, nil)

	// The default mode is "deny": opening a window would have no effect, so the
	// handler must refuse it.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/agent-1/reregistration-window", bytes.NewReader([]byte(`{"hours": 4}`)))
	req.SetPathValue("id", "agent-1")
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	w := httptest.NewRecorder()
	api.SetReregistrationWindowHandler(database)(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 outside window mode, got %d (body=%s)", w.Code, w.Body.String())
	}
	var window sql.NullString
	if err := database.QueryRow(`SELECT reregistration_window_until FROM agents WHERE agent_id = ?`, "agent-1").Scan(&window); err != nil {
		t.Fatalf("read window: %v", err)
	}
	if window.Valid {
		t.Fatalf("expected no window to be set, got %q", window.String)
	}
	if n := testutil.CountAuditAction(t, database, "agent.reregistration_window"); n != 0 {
		t.Fatalf("expected 0 window audit, got %d", n)
	}
}
