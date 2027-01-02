package dsc_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/api"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// TestGetAgents_RebootFilters verifies that ?reboot_pending=true|false and
// ?reboot_loop=true correctly filter the node list.
func TestGetAgents_RebootFilters(t *testing.T) {
	database := testutil.SetupAgentsDB(t)

	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, reboot_pending, reboot_loop, reboot_request_count, reboot_pending_since, reboot_requested_by) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		"pending", "PN", 1, 0, 2, "2026-01-01 00:00:00", "Mod:Res")
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, reboot_pending, reboot_loop) VALUES (?, ?, ?, ?)`,
		"normal", "NN", 0, 0)
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, reboot_pending, reboot_loop) VALUES (?, ?, ?, ?)`,
		"loop", "LN", 1, 1)

	oldShared := store.Shared()
	oldAppConfig := config.Current
	defer func() {
		store.SetShared(oldShared)
		config.Current = oldAppConfig
	}()
	store.SetShared(database)
	config.Current = &config.AppConfig{Database: config.DBConfig{Driver: "sqlite"}}

	// ?reboot_pending=true -> pending + loop (both have reboot_pending=1).
	req := httptest.NewRequest(http.MethodGet, "/api/v1/agents?reboot_pending=true", nil)
	rec := httptest.NewRecorder()
	api.GetAgentsHandler(database)(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("reboot_pending=true status = %d (body: %s)", rec.Code, rec.Body.String())
	}
	ids := decodeAgentIDs(t, rec.Body.Bytes())
	assertContains(t, ids, "pending")
	assertContains(t, ids, "loop")
	assertNotContains(t, ids, "normal")

	// ?reboot_pending=false -> normal alone.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/agents?reboot_pending=false", nil)
	rec = httptest.NewRecorder()
	api.GetAgentsHandler(database)(rec, req)
	ids = decodeAgentIDs(t, rec.Body.Bytes())
	assertNotContains(t, ids, "pending")
	assertNotContains(t, ids, "loop")
	assertContains(t, ids, "normal")

	// ?reboot_loop=true -> loop alone.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/agents?reboot_loop=true", nil)
	rec = httptest.NewRecorder()
	api.GetAgentsHandler(database)(rec, req)
	ids = decodeAgentIDs(t, rec.Body.Bytes())
	assertNotContains(t, ids, "pending")
	assertContains(t, ids, "loop")
	assertNotContains(t, ids, "normal")
}

// TestGetAgents_RebootStats verifies that ?stats exposes reboot_pending and
// reboot_loop.
func TestGetAgents_RebootStats(t *testing.T) {
	database := testutil.SetupAgentsDB(t)

	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, reboot_pending, reboot_loop) VALUES (?, ?, ?, ?)`, "p1", "P1", 1, 0)
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, reboot_pending, reboot_loop) VALUES (?, ?, ?, ?)`, "p2", "P2", 1, 1)
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, reboot_pending, reboot_loop) VALUES (?, ?, ?, ?)`, "n1", "N1", 0, 0)
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, quarantined) VALUES (?, ?, ?)`, "q1", "QN", 1)

	oldShared := store.Shared()
	oldAppConfig := config.Current
	defer func() {
		store.SetShared(oldShared)
		config.Current = oldAppConfig
	}()
	store.SetShared(database)
	config.Current = &config.AppConfig{Database: config.DBConfig{Driver: "sqlite"}}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/agents?stats", nil)
	rec := httptest.NewRecorder()
	api.GetAgentsHandler(database)(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("stats status = %d (body: %s)", rec.Code, rec.Body.String())
	}
	var stats map[string]int
	if err := json.Unmarshal(rec.Body.Bytes(), &stats); err != nil {
		t.Fatalf("decode stats: %v", err)
	}
	if stats["reboot_pending"] != 2 {
		t.Fatalf("reboot_pending = %d, want 2", stats["reboot_pending"])
	}
	if stats["reboot_loop"] != 1 {
		t.Fatalf("reboot_loop = %d, want 1", stats["reboot_loop"])
	}
	if stats["quarantined"] != 1 {
		t.Fatalf("quarantined = %d, want 1", stats["quarantined"])
	}
}

func decodeAgentIDs(t *testing.T, body []byte) []string {
	t.Helper()
	var agents []struct {
		AgentID string `json:"agent_id"`
	}
	if err := json.Unmarshal(body, &agents); err != nil {
		t.Fatalf("decode agents: %v (body: %s)", err, body)
	}
	ids := make([]string, 0, len(agents))
	for _, a := range agents {
		ids = append(ids, a.AgentID)
	}
	return ids
}

func assertContains(t *testing.T, ids []string, want string) {
	t.Helper()
	for _, id := range ids {
		if id == want {
			return
		}
	}
	t.Fatalf("expected %q to be present, got %v", want, ids)
}

func assertNotContains(t *testing.T, ids []string, want string) {
	t.Helper()
	for _, id := range ids {
		if id == want {
			t.Fatalf("expected %q to be absent, got %v", want, ids)
		}
	}
}
