package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// setupF31DB builds a DB with the deployment-group tables, agent tags, the
// dependency DAG and an admin API token, ready to exercise the SEC2/F31 overlap
// and matching-priority behaviour.
func setupF31DB(t *testing.T) (*sql.DB, string) {
	t.Helper()
	database := testutil.SetupReregDB(t)
	for _, stmt := range []string{
		`CREATE TABLE deployment_groups (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, description TEXT, position INTEGER DEFAULT 0, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)`,
		`CREATE TABLE group_rules (id INTEGER PRIMARY KEY AUTOINCREMENT, group_id INTEGER NOT NULL, match_on TEXT NOT NULL DEFAULT 'name', name_pattern TEXT, tag_key TEXT, tag_value TEXT, priority INTEGER DEFAULT 0, enabled INTEGER DEFAULT 1, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)`,
		`CREATE TABLE agent_group_assignments (agent_id TEXT PRIMARY KEY, group_id INTEGER NOT NULL, reason TEXT, forced_by TEXT, forced_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)`,
		`CREATE TABLE agent_tags (agent_id TEXT, tag_key TEXT NOT NULL, tag_value TEXT NOT NULL, PRIMARY KEY (agent_id, tag_key, tag_value))`,
		`CREATE TABLE group_dependencies (group_id INTEGER NOT NULL, depends_on_group_id INTEGER NOT NULL)`,
	} {
		if _, err := database.Exec(stmt); err != nil {
			t.Fatalf("create table: %v", err)
		}
	}
	testutil.InjectShared(t, database, false)
	config.Current.Database.Driver = "sqlite"
	token := testutil.SeedAPIToken(t, database, "admin")
	return database, token
}

func f31AdminReq(t *testing.T, token, method, url, body string) *http.Request {
	t.Helper()
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, url, strings.NewReader(body))
	} else {
		req = httptest.NewRequest(method, url, nil)
	}
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "test@admin.local"))
	return req
}

func seedF31Agent(t *testing.T, database *sql.DB, agentID, nodeName string) {
	t.Helper()
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name) VALUES (?, ?)`, agentID, nodeName)
}

// TestGroupOverlapsHandler_ListsOverlapHighWhenWinnerUpstream verifies the SEC2/F31
// overlap endpoint: a node matching two rings is listed with the ring it resolves
// to and the others it also matches; High=true when the winning ring is upstream
// of another matched ring in the release order.
func TestGroupOverlapsHandler_ListsOverlapHighWhenWinnerUpstream(t *testing.T) {
	database, token := setupF31DB(t)
	// ring-1 (position 1) is the winner; ring-2 (position 2) also matches. ring-2
	// depends on ring-1, so ring-1 is upstream of ring-2 → high risk.
	testutil.MustExec(t, database, `INSERT INTO deployment_groups (id, name, position) VALUES (1, 'ring-1', 1)`)
	testutil.MustExec(t, database, `INSERT INTO deployment_groups (id, name, position) VALUES (2, 'ring-2', 2)`)
	testutil.MustExec(t, database, `INSERT INTO group_rules (group_id, match_on, tag_key, tag_value, priority, enabled) VALUES (1, 'tag', 'env', 'prod', 1, 1)`)
	testutil.MustExec(t, database, `INSERT INTO group_rules (group_id, match_on, tag_key, tag_value, priority, enabled) VALUES (2, 'tag', 'env', 'prod', 1, 1)`)
	testutil.MustExec(t, database, `INSERT INTO group_dependencies (group_id, depends_on_group_id) VALUES (2, 1)`)
	seedF31Agent(t, database, "agent-1", "node-1")
	testutil.MustExec(t, database, `INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES ('agent-1', 'env', 'prod')`)

	w := httptest.NewRecorder()
	GroupOverlapsHandler(store.NewGroupStore(database, ""))(w, f31AdminReq(t, token, http.MethodGet, "/api/v1/groups/overlaps", ""))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body=%s)", w.Code, w.Body.String())
	}
	var overlaps []schema.GroupOverlap
	if err := json.Unmarshal(w.Body.Bytes(), &overlaps); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(overlaps) != 1 {
		t.Fatalf("expected 1 overlap, got %d (%+v)", len(overlaps), overlaps)
	}
	o := overlaps[0]
	if o.AgentID != "agent-1" || o.Resolved != "ring-1" || o.WinnerID != 1 {
		t.Fatalf("unexpected overlap %+v", o)
	}
	if len(o.Others) != 1 || o.Others[0] != "ring-2" {
		t.Fatalf("expected others=[ring-2], got %+v", o.Others)
	}
	if !o.High {
		t.Fatalf("expected High=true when the winner is upstream of ring-2, got %+v", o)
	}
}

// TestGroupOverlapsHandler_NoHighWhenWinnerNotUpstream adds a second, independent
// overlap (no dependency between the matched rings) and asserts High=false.
func TestGroupOverlapsHandler_NoHighWhenWinnerNotUpstream(t *testing.T) {
	database, token := setupF31DB(t)
	testutil.MustExec(t, database, `INSERT INTO deployment_groups (id, name, position) VALUES (1, 'ring-a', 1)`)
	testutil.MustExec(t, database, `INSERT INTO deployment_groups (id, name, position) VALUES (2, 'ring-b', 2)`)
	testutil.MustExec(t, database, `INSERT INTO group_rules (group_id, match_on, tag_key, tag_value, priority, enabled) VALUES (1, 'tag', 'env', 'staging', 1, 1)`)
	testutil.MustExec(t, database, `INSERT INTO group_rules (group_id, match_on, tag_key, tag_value, priority, enabled) VALUES (2, 'tag', 'env', 'prod', 1, 1)`)
	// No group_dependencies row: the winner is not upstream of the other.
	seedF31Agent(t, database, "agent-2", "node-2")
	testutil.MustExec(t, database, `INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES ('agent-2', 'env', 'staging')`)
	testutil.MustExec(t, database, `INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES ('agent-2', 'env', 'prod')`)

	w := httptest.NewRecorder()
	GroupOverlapsHandler(store.NewGroupStore(database, ""))(w, f31AdminReq(t, token, http.MethodGet, "/api/v1/groups/overlaps", ""))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body=%s)", w.Code, w.Body.String())
	}
	var overlaps []schema.GroupOverlap
	_ = json.Unmarshal(w.Body.Bytes(), &overlaps)
	for _, o := range overlaps {
		if o.AgentID == "agent-2" && o.High {
			t.Fatalf("expected High=false when the winner is not upstream, got %+v", o)
		}
	}
}

// TestAgentTagsSetHandler_Overlap409ThenConfirm verifies the SEC2/F31 single tag
// write: adding env=prod to a node that already carries env=dev (matching two
// rings) is refused with 409, and accepted with confirm_overlap=true.
func TestAgentTagsSetHandler_Overlap409ThenConfirm(t *testing.T) {
	database, token := setupF31DB(t)
	testutil.MustExec(t, database, `INSERT INTO deployment_groups (id, name, position) VALUES (1, 'ring-dev', 1)`)
	testutil.MustExec(t, database, `INSERT INTO deployment_groups (id, name, position) VALUES (2, 'ring-prod', 2)`)
	testutil.MustExec(t, database, `INSERT INTO group_rules (group_id, match_on, tag_key, tag_value, priority, enabled) VALUES (1, 'tag', 'env', 'dev', 1, 1)`)
	testutil.MustExec(t, database, `INSERT INTO group_rules (group_id, match_on, tag_key, tag_value, priority, enabled) VALUES (2, 'tag', 'env', 'prod', 1, 1)`)
	seedF31Agent(t, database, "agent-1", "node-1")
	testutil.MustExec(t, database, `INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES ('agent-1', 'env', 'dev')`)

	// Without confirmation: 409 with both matched rings.
	req := f31AdminReq(t, token, http.MethodPut, "/api/v1/agents/agent-1/tags", `{"key":"env","value":"prod"}`)
	req.SetPathValue("id", "agent-1")
	w := httptest.NewRecorder()
	AgentTagsSetHandler(store.NewTagStore(database, ""))(w, req)
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409, got %d (body=%s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "ring-dev") || !strings.Contains(w.Body.String(), "ring-prod") {
		t.Fatalf("expected 409 to list both rings, got %s", w.Body.String())
	}
	// The tag must not have been written.
	if n := countAgentTags(t, database, "agent-1", "env", "prod"); n != 0 {
		t.Fatalf("expected env=prod not written on 409, got %d", n)
	}

	// With confirmation: accepted and audited.
	req2 := f31AdminReq(t, token, http.MethodPut, "/api/v1/agents/agent-1/tags", `{"key":"env","value":"prod","confirm_overlap":true}`)
	req2.SetPathValue("id", "agent-1")
	w2 := httptest.NewRecorder()
	AgentTagsSetHandler(store.NewTagStore(database, ""))(w2, req2)
	if w2.Code != http.StatusNoContent {
		t.Fatalf("expected 204 with confirmation, got %d (body=%s)", w2.Code, w2.Body.String())
	}
	if n := countAgentTags(t, database, "agent-1", "env", "prod"); n != 1 {
		t.Fatalf("expected env=prod written after confirmation, got %d", n)
	}
	if n := testutil.CountAuditRows(t, database, "tag.overlap.confirm"); n < 1 {
		t.Fatalf("expected a tag.overlap.confirm audit row, got %d", n)
	}
}

// TestBulkAgentsTagsHandler_Overlap409ThenConfirm verifies the SEC2/F31 bulk tag
// write: a bulk tag that would make a node match two rings is refused with 409
// unless confirm_overlap=true.
func TestBulkAgentsTagsHandler_Overlap409ThenConfirm(t *testing.T) {
	database, token := setupF31DB(t)
	testutil.MustExec(t, database, `INSERT INTO deployment_groups (id, name, position) VALUES (1, 'ring-dev', 1)`)
	testutil.MustExec(t, database, `INSERT INTO deployment_groups (id, name, position) VALUES (2, 'ring-prod', 2)`)
	testutil.MustExec(t, database, `INSERT INTO group_rules (group_id, match_on, tag_key, tag_value, priority, enabled) VALUES (1, 'tag', 'env', 'dev', 1, 1)`)
	testutil.MustExec(t, database, `INSERT INTO group_rules (group_id, match_on, tag_key, tag_value, priority, enabled) VALUES (2, 'tag', 'env', 'prod', 1, 1)`)
	seedF31Agent(t, database, "agent-1", "node-1")
	testutil.MustExec(t, database, `INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES ('agent-1', 'env', 'dev')`)

	// Without confirmation: 409.
	w := httptest.NewRecorder()
	BulkAgentsTagsHandler(store.NewTagStore(database, ""))(w, f31AdminReq(t, token, http.MethodPut, "/api/v1/agents/bulk/tags", `{"agent_ids":["agent-1"],"key":"env","value":"prod"}`))
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409, got %d (body=%s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "agent-1") {
		t.Fatalf("expected 409 to list agent-1, got %s", w.Body.String())
	}
	if n := countAgentTags(t, database, "agent-1", "env", "prod"); n != 0 {
		t.Fatalf("expected env=prod not written on 409, got %d", n)
	}

	// With confirmation: accepted and audited.
	w2 := httptest.NewRecorder()
	BulkAgentsTagsHandler(store.NewTagStore(database, ""))(w2, f31AdminReq(t, token, http.MethodPut, "/api/v1/agents/bulk/tags", `{"agent_ids":["agent-1"],"key":"env","value":"prod","confirm_overlap":true}`))
	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200 with confirmation, got %d (body=%s)", w2.Code, w2.Body.String())
	}
	if n := countAgentTags(t, database, "agent-1", "env", "prod"); n != 1 {
		t.Fatalf("expected env=prod written after confirmation, got %d", n)
	}
	if n := testutil.CountAuditRows(t, database, "tag.overlap.confirm"); n < 1 {
		t.Fatalf("expected a tag.overlap.confirm audit row, got %d", n)
	}
}

// TestPreEnrollAgentHandler_Overlap409ThenConfirm verifies the SEC2/F31 pre-enroll
// path: a tag set that would make the node match two rings is refused with 409
// unless confirm_overlap=true.
func TestPreEnrollAgentHandler_Overlap409ThenConfirm(t *testing.T) {
	database, token := setupF31DB(t)
	testutil.MustExec(t, database, `INSERT INTO deployment_groups (id, name, position) VALUES (1, 'ring-dev', 1)`)
	testutil.MustExec(t, database, `INSERT INTO deployment_groups (id, name, position) VALUES (2, 'ring-prod', 2)`)
	testutil.MustExec(t, database, `INSERT INTO group_rules (group_id, match_on, tag_key, tag_value, priority, enabled) VALUES (1, 'tag', 'env', 'dev', 1, 1)`)
	testutil.MustExec(t, database, `INSERT INTO group_rules (group_id, match_on, tag_key, tag_value, priority, enabled) VALUES (2, 'tag', 'env', 'prod', 1, 1)`)

	// Without confirmation: 409, and no agent row is left behind.
	w := httptest.NewRecorder()
	PreEnrollAgentHandler(database)(w, f31AdminReq(t, token, http.MethodPost, "/api/v1/agents/preenroll", `{"node_name":"node-pre","tags":[{"key":"env","value":"dev"},{"key":"env","value":"prod"}]}`))
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409, got %d (body=%s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "ring-dev") || !strings.Contains(w.Body.String(), "ring-prod") {
		t.Fatalf("expected 409 to list both rings, got %s", w.Body.String())
	}

	// With confirmation: accepted and audited.
	w2 := httptest.NewRecorder()
	PreEnrollAgentHandler(database)(w2, f31AdminReq(t, token, http.MethodPost, "/api/v1/agents/preenroll", `{"node_name":"node-pre","tags":[{"key":"env","value":"dev"},{"key":"env","value":"prod"}],"confirm_overlap":true}`))
	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200 with confirmation, got %d (body=%s)", w2.Code, w2.Body.String())
	}
	if n := testutil.CountAuditRows(t, database, "tag.overlap.confirm"); n < 1 {
		t.Fatalf("expected a tag.overlap.confirm audit row, got %d", n)
	}
}

// TestGroupUpdateHandler_PositionChangePreview verifies the SEC2/F31 position
// change: reordering a ring reports the number of nodes that would move, requires
// confirmation above zero (409 otherwise, nothing moves), and audits the move when
// confirmed.
func TestGroupUpdateHandler_PositionChangePreview(t *testing.T) {
	database, token := setupF31DB(t)
	testutil.MustExec(t, database, `INSERT INTO deployment_groups (id, name, position) VALUES (1, 'ring-a', 1)`)
	testutil.MustExec(t, database, `INSERT INTO deployment_groups (id, name, position) VALUES (2, 'ring-b', 2)`)
	testutil.MustExec(t, database, `INSERT INTO group_rules (group_id, match_on, tag_key, tag_value, priority, enabled) VALUES (1, 'tag', 'env', 'prod', 1, 1)`)
	testutil.MustExec(t, database, `INSERT INTO group_rules (group_id, match_on, tag_key, tag_value, priority, enabled) VALUES (2, 'tag', 'env', 'prod', 1, 1)`)
	seedF31Agent(t, database, "agent-1", "node-1")
	testutil.MustExec(t, database, `INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES ('agent-1', 'env', 'prod')`)

	// Moving ring-b to position 0 makes it win over ring-a, moving the node.
	// Without confirmation: 409 with would_move>0, and ring-b stays at position 2.
	w := httptest.NewRecorder()
	req := f31AdminReq(t, token, http.MethodPut, "/api/v1/groups/2", `{"name":"ring-b","position":0}`)
	req.SetPathValue("id", "2")
	GroupUpdateHandler(store.NewGroupStore(database, ""))(w, req)
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 without confirmation, got %d (body=%s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"would_move":1`) {
		t.Fatalf("expected would_move=1 in the 409 body, got %s", w.Body.String())
	}
	var pos int
	if err := database.QueryRow(`SELECT position FROM deployment_groups WHERE id = 2`).Scan(&pos); err != nil {
		t.Fatalf("read position: %v", err)
	}
	if pos != 2 {
		t.Fatalf("expected ring-b position to be reverted to 2, got %d", pos)
	}

	// With confirmation: applied, audited as group.rule_change.
	w2 := httptest.NewRecorder()
	req2 := f31AdminReq(t, token, http.MethodPut, "/api/v1/groups/2", `{"name":"ring-b","position":0,"confirm_change":true}`)
	req2.SetPathValue("id", "2")
	GroupUpdateHandler(store.NewGroupStore(database, ""))(w2, req2)
	if w2.Code != http.StatusNoContent {
		t.Fatalf("expected 204 with confirmation, got %d (body=%s)", w2.Code, w2.Body.String())
	}
	if err := database.QueryRow(`SELECT position FROM deployment_groups WHERE id = 2`).Scan(&pos); err != nil {
		t.Fatalf("read position: %v", err)
	}
	if pos != 0 {
		t.Fatalf("expected ring-b position to be 0 after confirmation, got %d", pos)
	}
	if n := testutil.CountAuditRows(t, database, "group.rule_change"); n < 1 {
		t.Fatalf("expected a group.rule_change audit row, got %d", n)
	}
}
