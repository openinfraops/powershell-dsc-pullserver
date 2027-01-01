package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/testutil"
)

// Without a configuration repository nothing can be compiled: the console must not be
// told that the compilation started (#7).
func TestRecompileWithoutRepository(t *testing.T) {
	db := setupMigratedAPI(t)
	id, token := seedUser(t, db, "admin@x.local", "admin")
	if _, err := db.Exec(`INSERT INTO agents (agent_id, node_name, state) VALUES ('a1', 'n1', 'Success')`); err != nil {
		t.Fatal(err)
	}
	s := store.NewNodeStore(db, "sqlite")

	req := apiTokenReq(http.MethodPost, "/api/v1/agents/a1/recompile", token, id, nil)
	req.SetPathValue("id", "a1")
	w := httptest.NewRecorder()
	AgentRecompileHandler(s)(w, req)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "no configuration repository") {
		t.Errorf("one node: %d %s", w.Code, w.Body.String())
	}

	w = httptest.NewRecorder()
	BulkAgentsRecompileHandler(s)(w, apiTokenReq(http.MethodPost, "/api/v1/agents/bulk/recompile", token, id, strings.NewReader(`{"agent_ids":["a1","missing"]}`)))
	var res bulkAgentResult
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatalf("%v: %s", err, w.Body.String())
	}
	if w.Code != http.StatusOK || res.Processed != 0 || res.Failed != 2 || len(res.Errors) != 2 {
		t.Errorf("several nodes: %d %+v", w.Code, res)
	}
}

func agentNeedsRecompile(t *testing.T, db *sql.DB, agentID string) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT needs_recompile FROM agents WHERE agent_id = ?`, agentID).Scan(&n); err != nil {
		t.Fatalf("read needs_recompile for %s: %v", agentID, err)
	}
	return n
}

// A pre-enrolment whose name is held by an active node is refused with a clear message,
// and nothing is marked (#170).
func TestRecompilePreEnrolmentWithActiveNode(t *testing.T) {
	db := setupMigratedAPI(t)
	id, token := seedUser(t, db, "admin@x.local", "admin")
	if err := store.SaveConfigurationRepoSettings(db, "sqlite", store.ConfigurationRepoSettings{
		URL: "https://git.example.test/r.git", Directory: t.TempDir(), CompilerScript: "c.ps1", SyncIntervalMins: 60,
	}); err != nil {
		t.Fatal(err)
	}
	testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name, needs_recompile) VALUES ('a1', 'Web01', 0), ('TEMP-1', 'WEB01', 0), ('TEMP-2', 'WEB02', 0)`)
	s := store.NewNodeStore(db, "sqlite")

	req := apiTokenReq(http.MethodPost, "/api/v1/agents/TEMP-1/recompile", token, id, nil)
	req.SetPathValue("id", "TEMP-1")
	w := httptest.NewRecorder()
	AgentRecompileHandler(s)(w, req)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "active node already has the name") {
		t.Errorf("one node: %d %s", w.Code, w.Body.String())
	}
	if n := agentNeedsRecompile(t, db, "TEMP-1"); n != 0 {
		t.Errorf("needs_recompile after a refused recompile = %d, want 0", n)
	}

	w = httptest.NewRecorder()
	BulkAgentsRecompileHandler(s)(w, apiTokenReq(http.MethodPost, "/api/v1/agents/bulk/recompile", token, id, strings.NewReader(`{"agent_ids":["TEMP-1","missing"]}`)))
	var res bulkAgentResult
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatalf("%v: %s", err, w.Body.String())
	}
	if w.Code != http.StatusOK || res.Processed != 0 || res.Failed != 2 || len(res.Errors) != 2 {
		t.Errorf("several nodes: %d %+v", w.Code, res)
	}
	if errs := strings.Join(res.Errors, " | "); !strings.Contains(errs, "TEMP-1") || !strings.Contains(errs, "active node already has the name") {
		t.Errorf("errors: %s", errs)
	}
	if n := agentNeedsRecompile(t, db, "TEMP-1"); n != 0 {
		t.Errorf("needs_recompile after a refused bulk recompile = %d, want 0", n)
	}
}

// A ring synchronisation leaves out a pre-enrolment whose name is held by an active node:
// the other members stay marked, the refused one does not (#170).
func TestGroupSyncPreEnrolmentWithActiveNode(t *testing.T) {
	db := setupMigratedAPI(t)
	id, token := seedUser(t, db, "admin@x.local", "admin")
	testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name, needs_recompile) VALUES ('a1', 'Web01', 0), ('TEMP-1', 'WEB01', 0), ('TEMP-2', 'WEB02', 0)`)
	gid, err := store.CreateGroup(db, "ring-1", "", 1)
	if err != nil {
		t.Fatal(err)
	}
	testutil.MustExec(t, db, `INSERT INTO agent_group_assignments (agent_id, group_id, reason) VALUES ('TEMP-1', ?, 'test'), ('TEMP-2', ?, 'test')`, gid, gid)
	req := apiTokenReq(http.MethodPost, fmt.Sprintf("/api/v1/groups/%d/sync", gid), token, id, nil)
	req.SetPathValue("id", strconv.FormatInt(gid, 10))
	w := httptest.NewRecorder()
	GroupSyncHandler(store.NewGroupStore(db, "sqlite"))(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	var res map[string]int
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatalf("%v: %s", err, w.Body.String())
	}
	if res["synced"] != 2 {
		t.Errorf("synced = %d, want 2", res["synced"])
	}
	if n := agentNeedsRecompile(t, db, "TEMP-1"); n != 0 {
		t.Errorf("needs_recompile of the refused pre-enrolment = %d, want 0", n)
	}
	if n := agentNeedsRecompile(t, db, "TEMP-2"); n != 1 {
		t.Errorf("needs_recompile of the other member = %d, want 1", n)
	}
}
