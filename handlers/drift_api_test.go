package handlers

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
)

// setupDriftHandlerDB creates a DB with the agents table plus the drift tables
// needed by the drift endpoints.
func setupDriftHandlerDB(t *testing.T) *sql.DB {
	t.Helper()
	database := setupAgentsDB(t)
	if err := db.EnsureDriftSchema(database, "sqlite"); err != nil {
		t.Fatalf("EnsureDriftSchema: %v", err)
	}
	return database
}

func seedDriftEvent(t *testing.T, database *sql.DB, id int64, agentID, resourceID, driftType, status string) {
	t.Helper()
	if _, err := database.Exec(`INSERT INTO drift_events (id, agent_id, config_checksum, config_version, resource_id, resource_name, instance_name, module_name, drift_type, transition_count, status, first_seen, last_seen)
		VALUES (?, ?, 'cksum', 'cfg', ?, ?, 'inst', 'MSFT_x', ?, ?, ?, '2026-01-01 12:00:00', '2026-01-01 12:00:00')`,
		id, agentID, resourceID, resourceID, driftType, 1, status); err != nil {
		t.Fatalf("seed drift event: %v", err)
	}
}

func TestDriftEventsListHandler(t *testing.T) {
	database := setupDriftHandlerDB(t)
	injectShared(t, database, false)

	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name) VALUES ('a1', 'NODE-A')`); err != nil {
		t.Fatal(err)
	}
	seedDriftEvent(t, database, 1, "a1", "R1", "regression", "open")
	seedDriftEvent(t, database, 2, "a1", "R2", "flip", "resolved")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/drift_events?status=open", nil)
	rec := httptest.NewRecorder()
	DriftEventsListHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d (body: %s)", rec.Code, rec.Body.String())
	}
	var out struct {
		Events []db.DriftEvent `json:"events"`
		Count  int             `json:"count"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Count != 1 || len(out.Events) != 1 {
		t.Fatalf("expected 1 open event, got count=%d len=%d", out.Count, len(out.Events))
	}
	e := out.Events[0]
	if e.AgentID != "a1" || e.NodeName != "NODE-A" || e.ResourceID != "R1" || e.DriftType != "regression" || e.Status != "open" {
		t.Fatalf("unexpected event: %+v", e)
	}
}

func TestDriftEventsListHandler_FilterByAgent(t *testing.T) {
	database := setupDriftHandlerDB(t)
	injectShared(t, database, false)

	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name) VALUES ('a1', 'NODE-A'), ('a2', 'NODE-B')`); err != nil {
		t.Fatal(err)
	}
	seedDriftEvent(t, database, 1, "a1", "R1", "regression", "open")
	seedDriftEvent(t, database, 2, "a2", "R2", "flip", "open")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/drift_events?agent_id=a2", nil)
	rec := httptest.NewRecorder()
	DriftEventsListHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d (body: %s)", rec.Code, rec.Body.String())
	}
	var out struct {
		Events []db.DriftEvent `json:"events"`
		Count  int             `json:"count"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Count != 1 || out.Events[0].AgentID != "a2" {
		t.Fatalf("expected only agent a2 event, got count=%d", out.Count)
	}
}
