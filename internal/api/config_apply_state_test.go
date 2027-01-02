package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// TestHandleStats_CompliantExcludesPending is the maintainer scenario at the API
// level: a node that reports Success for an OLD MOF (config_apply_state=pending)
// must NOT be counted as compliant, and must be counted under the pending bucket.
func TestHandleStats_CompliantExcludesPending(t *testing.T) {
	database := testutil.SetupAgentsDB(t)

	seed := func(id, state, applyState string) {
		t.Helper()
		if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, state, config_apply_state) VALUES (?, ?, ?, ?)`, id, id, state, applyState); err != nil {
			t.Fatalf("seed %s: %v", id, err)
		}
	}
	// applied target + success -> compliant.
	seed("a1", "success", store.ConfigApplyStateApplied)
	// pending config + success (held-back node reporting old MOF) -> NOT compliant.
	seed("a2", "success", store.ConfigApplyStatePending)
	// pending config + failure -> NOT compliant, and pending.
	seed("a3", "failure", store.ConfigApplyStatePending)
	// failed target -> failed (state is success here because the report succeeded
	// for the target but a later check failed; keep it simple: not compliant).
	seed("a4", "failure", store.ConfigApplyStateFailed)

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
	GetAgentsHandler(database)(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("stats status = %d (body: %s)", rec.Code, rec.Body.String())
	}

	var out map[string]int
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode stats: %v", err)
	}
	if out["compliant"] != 1 {
		t.Fatalf("compliant = %d, want 1 (only a1)", out["compliant"])
	}
	if out["pending_config"] != 2 {
		t.Fatalf("pending_config = %d, want 2 (a2, a3)", out["pending_config"])
	}
	if out["failed"] != 2 {
		t.Fatalf("failed = %d, want 2 (a3, a4)", out["failed"])
	}
}

// TestListAgentsDataTable_ConfigApplyStateFilter verifies the ?config_apply_state
// filter and search on the new column.
func TestListAgentsDataTable_ConfigApplyStateFilter(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	for _, id := range []string{"a-applied", "a-pending", "a-failed"} {
		applyState := "pending"
		switch id {
		case "a-applied":
			applyState = store.ConfigApplyStateApplied
		case "a-failed":
			applyState = store.ConfigApplyStateFailed
		}
		if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, state, config_apply_state) VALUES (?, ?, 'success', ?)`, id, id, applyState); err != nil {
			t.Fatalf("seed %s: %v", id, err)
		}
	}

	oldShared := store.Shared()
	oldAppConfig := config.Current
	defer func() {
		store.SetShared(oldShared)
		config.Current = oldAppConfig
	}()
	store.SetShared(database)
	config.Current = &config.AppConfig{Database: config.DBConfig{Driver: "sqlite"}}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/agents?config_apply_state=applied&draw=1", nil)
	rec := httptest.NewRecorder()
	ListAgentsDataTableHandler(database)(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("filter status = %d (body: %s)", rec.Code, rec.Body.String())
	}
	var out agentDTResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(out.Data) != 1 || out.Data[0].AgentID != "a-applied" {
		t.Fatalf("filter applied returned %d rows, want only a-applied", len(out.Data))
	}
	if out.Data[0].ConfigApplyState == nil || *out.Data[0].ConfigApplyState != store.ConfigApplyStateApplied {
		t.Fatalf("config_apply_state not populated in the row")
	}
}

// TestMarkConfigurationAgentsPendingApply_SetsApplyState verifies spec §1.4
// tests 6 and 12: publishing/reverting a configuration puts the linked nodes in
// BOTH state='pending_apply' (legacy, preserved for backward compatibility) and
// config_apply_state='pending' (the rc3 deployment status), while pre-enrolled
// nodes (waiting_for_registration) are left untouched.
func TestMarkConfigurationAgentsPendingApply_SetsApplyState(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	oldConfig := config.Current
	config.Current = &config.AppConfig{Database: config.DBConfig{Driver: "sqlite"}}
	t.Cleanup(func() { config.Current = oldConfig })

	testutil.MustExec(t, database, `CREATE TABLE agent_configurations (
		agent_id TEXT, configuration_name TEXT, PRIMARY KEY (agent_id, configuration_name))`)
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, state) VALUES ('a-enrolled','n1','Success')`)
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, state) VALUES ('a-pre','n2','waiting_for_registration')`)
	testutil.MustExec(t, database, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES ('a-enrolled','cfg')`)
	testutil.MustExec(t, database, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES ('a-pre','cfg')`)

	markConfigurationAgentsPendingApply(database, "cfg")

	var st, cas string
	if err := database.QueryRow(`SELECT state, config_apply_state FROM agents WHERE agent_id='a-enrolled'`).Scan(&st, &cas); err != nil {
		t.Fatalf("read a-enrolled: %v", err)
	}
	if st != "pending_apply" || cas != store.ConfigApplyStatePending {
		t.Fatalf("enrolled node state=%q config_apply_state=%q, want pending_apply/pending", st, cas)
	}
	if err := database.QueryRow(`SELECT state, config_apply_state FROM agents WHERE agent_id='a-pre'`).Scan(&st, &cas); err != nil {
		t.Fatalf("read a-pre: %v", err)
	}
	if st != "waiting_for_registration" || cas != store.ConfigApplyStateUnknown {
		t.Fatalf("pre-enrolled node must stay untouched: state=%q config_apply_state=%q", st, cas)
	}
}

// TestListAgentsDataTable_ConfigApplyStateSort verifies the DataTable sort by
// the new column (DataTable column index 5 -> ORDER BY config_apply_state).
func TestListAgentsDataTable_ConfigApplyStateSort(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	for _, tc := range []struct{ id, applyState string }{
		{"a-failed", store.ConfigApplyStateFailed},
		{"a-applied", store.ConfigApplyStateApplied},
		{"a-pending", store.ConfigApplyStatePending},
	} {
		if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, state, config_apply_state) VALUES (?, ?, 'success', ?)`, tc.id, tc.id, tc.applyState); err != nil {
			t.Fatalf("seed %s: %v", tc.id, err)
		}
	}

	oldShared := store.Shared()
	oldAppConfig := config.Current
	defer func() {
		store.SetShared(oldShared)
		config.Current = oldAppConfig
	}()
	store.SetShared(database)
	config.Current = &config.AppConfig{Database: config.DBConfig{Driver: "sqlite"}}

	// order[0][column]=5 is the Deployment column; order asc => applied, then
	// failed, then pending (lexicographic string sort).
	req := httptest.NewRequest(http.MethodGet, "/api/v1/agents?draw=1&order[0][column]=5&order[0][dir]=asc", nil)
	rec := httptest.NewRecorder()
	ListAgentsDataTableHandler(database)(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("sort status = %d (body: %s)", rec.Code, rec.Body.String())
	}
	var out agentDTResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(out.Data) != 3 {
		t.Fatalf("sort returned %d rows, want 3", len(out.Data))
	}
	if *out.Data[0].ConfigApplyState != store.ConfigApplyStateApplied {
		t.Fatalf("asc sort first row = %q, want applied", *out.Data[0].ConfigApplyState)
	}
}

// TestExportAgentsCSV_ConfigApplyState verifies the CSV export carries the
// config_apply_state column and respects the ?config_apply_state filter.
func TestExportAgentsCSV_ConfigApplyState(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	testutil.InjectShared(t, database, false)
	config.Current.Database.Driver = "sqlite"
	token := testutil.SeedAPIToken(t, database, "admin")

	for _, tc := range []struct{ id, applyState string }{
		{"a-applied", store.ConfigApplyStateApplied},
		{"a-pending", store.ConfigApplyStatePending},
	} {
		if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, state, config_apply_state) VALUES (?, ?, 'success', ?)`, tc.id, tc.id, tc.applyState); err != nil {
			t.Fatalf("seed %s: %v", tc.id, err)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/agents/export?config_apply_state=applied", nil)
	req.Header.Set("Authorization", "Token "+token)
	rec := httptest.NewRecorder()
	ExportAgentsCSVHandler(database)(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("csv status = %d (body: %s)", rec.Code, rec.Body.String())
	}

	body := strings.TrimPrefix(rec.Body.String(), "\xEF\xBB\xBF")
	lines := strings.Split(strings.TrimRight(body, "\r\n"), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected header + 1 row, got %d lines", len(lines))
	}
	header := strings.Split(lines[0], ",")
	colIdx := -1
	for i, h := range header {
		if h == "config_apply_state" {
			colIdx = i
			break
		}
	}
	if colIdx == -1 {
		t.Fatalf("CSV header %v has no config_apply_state column", header)
	}
	if !strings.Contains(lines[1], "a-applied") {
		t.Fatalf("filtered CSV should contain only the applied node, got: %s", lines[1])
	}
	if strings.Contains(lines[1], "a-pending") {
		t.Fatalf("filtered CSV leaked a pending node: %s", lines[1])
	}
	cols := strings.Split(lines[1], ",")
	if cols[colIdx] != store.ConfigApplyStateApplied {
		t.Fatalf("config_apply_state column = %q, want %q", cols[colIdx], store.ConfigApplyStateApplied)
	}
}
