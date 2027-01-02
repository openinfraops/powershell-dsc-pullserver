package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// TestContract_NonAdminCannotWrite verifies the section 1.8 contract row "Only
// administrators write tags, rules, rings, policies and forced assignments": a
// non-admin (user) role gets 403 on every classification write endpoint, whether
// or not the payload is valid, so writes are rejected before any state change.
func TestContract_NonAdminCannotWrite(t *testing.T) {
	database, _, userToken := setupRolloutAPIDB(t)
	testutil.MustExec(t, database, `INSERT INTO deployment_groups (id, name, position) VALUES (1, 'ring-1', 1)`)
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name) VALUES ('agent-1', 'node-1')`)

	cases := []struct {
		name    string
		handler http.HandlerFunc
		method  string
		url     string
		body    string
		pathID  string
	}{
		{"set tag", AgentTagsSetHandler(store.NewTagStore(database, "")), http.MethodPut, "/api/v1/agents/agent-1/tags", `{"key":"env","value":"prod"}`, "agent-1"},
		{"bulk tags", BulkAgentsTagsHandler(store.NewTagStore(database, "")), http.MethodPut, "/api/v1/agents/bulk/tags", `{"agent_ids":["agent-1"],"key":"env","value":"prod"}`, ""},
		{"create group", GroupCreateHandler(store.NewGroupStore(database, "")), http.MethodPost, "/api/v1/groups", `{"name":"ring-2"}`, ""},
		{"update group", GroupUpdateHandler(store.NewGroupStore(database, "")), http.MethodPut, "/api/v1/groups/1", `{"name":"ring-1"}`, "1"},
		{"rollout policy", RolloutPolicyHandler(store.NewRolloutStore(database, "")), http.MethodPut, "/api/v1/rollout/policy/1", `{"promotion_percent":50}`, "1"},
		{"forced assignment", AgentGroupSetHandler(store.NewGroupStore(database, "")), http.MethodPut, "/api/v1/agents/agent-1/group", `{"group_id":1,"reason":"test"}`, "agent-1"},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req := httptest.NewRequest(c.method, c.url, strings.NewReader(c.body))
			req.Header.Set("Authorization", "Token "+userToken)
			req.Header.Set("Content-Type", "application/json")
			if c.pathID != "" {
				req.SetPathValue("id", c.pathID)
			}
			w := httptest.NewRecorder()
			c.handler(w, req)
			if w.Code != http.StatusForbidden {
				t.Fatalf("expected 403 for non-admin on %q, got %d (body=%s)", c.name, w.Code, w.Body.String())
			}
		})
	}
}
