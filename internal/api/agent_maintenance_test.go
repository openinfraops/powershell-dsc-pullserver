package api

import (
	"bytes"
	"context"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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

// The rings that depend on the one of the node are evaluated at once, without the monitor
// (#52): prod waits for a late node of rec, until that node is in maintenance.
func TestMaintenanceEvaluatesTheRings(t *testing.T) {
	db, admin, _ := setupRolloutAPIDB(t)
	mof := []byte(mofV2)
	sha := store.MofSHA256(mof)
	for _, q := range []string{
		`UPDATE dsc_settings SET group_deployment_enabled = 1, quarantine_enabled = 0`,
		`INSERT INTO deployment_groups (id, name, position) VALUES (1, 'rec', 1), (2, 'prod', 2)`,
		`INSERT INTO group_rules (group_id, match_on, tag_key, tag_value, name_pattern, priority, enabled) VALUES (1, 'tag', 'env', 'rec', '', 0, 1), (2, 'tag', 'env', 'prod', '', 0, 1)`,
		`INSERT INTO group_dependencies (group_id, depends_on_group_id) VALUES (2, 1)`,
		`INSERT INTO agent_tags (agent_id, tag_key, tag_value) SELECT 'r1', 'env', 'rec' UNION SELECT 'r2', 'env', 'rec' UNION SELECT 'p1', 'env', 'prod'`,
	} {
		if strings.Contains(q, "agent_tags") {
			for id, applied := range map[string]string{"r1": sha, "r2": "OLD", "p1": "OLD"} {
				testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name, state, applied_config_checksum) VALUES (?, ?, 'Success', ?)`, id, id, applied)
				testutil.MustExec(t, db, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, 'cfg')`, id)
			}
		}
		testutil.MustExec(t, db, q)
	}
	for _, id := range []int64{1, 2} {
		if err := store.SaveRolloutPolicy(db, "sqlite", store.RolloutPolicy{GroupID: id, GateEnabled: true, PromotionMode: "automatic", PromotionPercent: 100, FailureTolerancePct: 10}); err != nil {
			t.Fatal(err)
		}
	}
	seedConfiguration(t, db, "cfg", string(mof))
	<-store.RequestRolloutRefresh(db, "sqlite")

	wantProd := func(when string, state string) {
		t.Helper()
		var got string
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			g, err := store.GetGroupGate(db, 2)
			if err != nil {
				t.Fatal(err)
			}
			if got = g.State; got == state {
				return
			}
		}
		t.Fatalf("%s: prod is %q, want %q", when, got, state)
	}
	maintenance := func(body string) {
		t.Helper()
		req := rolloutReq(t, http.MethodPut, "/api/v1/agents/r2/maintenance", admin, body)
		req.SetPathValue("id", "r2")
		w := httptest.NewRecorder()
		SetAgentMaintenanceHandler(db)(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("maintenance: %d %s", w.Code, w.Body)
		}
	}
	wantProd("r2 is late", store.GateStateClosed)
	maintenance(`{"maintenance":true,"reason":"disk"}`)
	wantProd("r2 in maintenance", store.GateStateOpen)
	maintenance(`{"maintenance":false}`)
	wantProd("r2 is back", store.GateStateClosed)
	<-store.RequestRolloutRefresh(db, "sqlite")
}
