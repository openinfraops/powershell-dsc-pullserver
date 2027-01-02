package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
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
