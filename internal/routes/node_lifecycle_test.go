package routes

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// A script such as Terraform creates a node, deletes it and creates it again with an API
// token, also when the rings are released from the console only.
func TestNodeLifeCycleWithAToken(t *testing.T) {
	l := newSessionLab(t)
	testutil.MustExec(t, l.db, `UPDATE dsc_settings SET rollout_console_only = 1, group_deployment_enabled = 1`)
	type node struct {
		AgentID  string              `json:"agent_id"`
		Internal string              `json:"internal_dsc_id"`
		Tags     map[string][]string `json:"tags"`
	}
	call := func(method, path, body string, answer any) {
		t.Helper()
		w := l.do(method, path, body, nil, "Authorization", "Token "+l.tk.adminAPIToken)
		if w.Code != http.StatusOK && w.Code != http.StatusNoContent {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		if answer != nil {
			if err := json.Unmarshal(w.Body.Bytes(), answer); err != nil {
				t.Fatalf("%s %s: %v in %s", method, path, err, w.Body)
			}
		}
	}
	create := func(tag string) (created node) {
		t.Helper()
		call("POST", "/api/v1/agents/preenroll", `{"node_name":"tf01","tags":[{"key":"env","value":"`+tag+`"}]}`, &created)
		var list []node
		call("GET", "/api/v1/agents?node_name=tf01", "", &list)
		if len(list) != 1 || list[0].Internal != created.Internal || len(list[0].Tags["env"]) != 1 || list[0].Tags["env"][0] != tag {
			t.Fatalf("created %+v with env=%s, listed %+v", created, tag, list)
		}
		return created
	}
	first := create("prod")
	if again := create("prod"); again.Internal != first.Internal {
		t.Error("an active pre-enrolment must be kept")
	}
	call("DELETE", "/api/v1/agents/"+first.AgentID, "", nil)
	if second := create("rec"); second.Internal == first.Internal {
		t.Error("a node that is created again must have a new internal_dsc_id")
	}
	var purges int
	if err := l.db.QueryRow(`SELECT COUNT(*) FROM audit WHERE action = 'purge' AND user_email = 'admin@matrix.local'`).Scan(&purges); err != nil || purges != 1 {
		t.Errorf("%d purges in the audit (%v), want 1", purges, err)
	}
}
