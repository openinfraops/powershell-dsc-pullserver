package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// setupOrphanedDB builds a DB with the deployment-group tables plus the agents
// (from testutil.SetupReregDB) and an admin API token, ready to exercise the built-in
// "Orphaned" group endpoints.
func setupOrphanedDB(t *testing.T) (*sql.DB, string) {
	t.Helper()
	database := testutil.SetupReregDB(t)
	for _, stmt := range []string{
		`CREATE TABLE deployment_groups (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, description TEXT, position INTEGER DEFAULT 0)`,
		`CREATE TABLE group_rules (id INTEGER PRIMARY KEY AUTOINCREMENT, group_id INTEGER NOT NULL, match_on TEXT NOT NULL DEFAULT 'name', name_pattern TEXT, tag_key TEXT, tag_value TEXT, priority INTEGER DEFAULT 0, enabled INTEGER DEFAULT 1)`,
		`CREATE TABLE agent_group_assignments (agent_id TEXT PRIMARY KEY, group_id INTEGER NOT NULL, reason TEXT, forced_by TEXT, forced_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)`,
		`CREATE TABLE agent_tags (agent_id TEXT, tag_key TEXT NOT NULL, tag_value TEXT NOT NULL, PRIMARY KEY (agent_id, tag_key, tag_value))`,
	} {
		if _, err := database.Exec(stmt); err != nil {
			t.Fatalf("create table: %v", err)
		}
	}
	token := testutil.SeedAPIToken(t, database, "admin")
	return database, token
}

func seedOrphanedGroup(t *testing.T, database *sql.DB, agentID, nodeName string) {
	t.Helper()
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name) VALUES (?, ?)`, agentID, nodeName)
	// R3: a node is orphaned (served last) only when it carries a tag that matches
	// no rule. An untagged node would be quarantined instead, so we give it a
	// non-matching tag.
	if err := store.SetAgentTag(database, "sqlite", agentID, "env", "staging"); err != nil {
		t.Fatalf("tag: %v", err)
	}
}

func seedGroupedAgent(t *testing.T, database *sql.DB, agentID, nodeName string) {
	t.Helper()
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name) VALUES (?, ?)`, agentID, nodeName)
	if err := store.SetAgentTag(database, "sqlite", agentID, "env", "prod"); err != nil {
		t.Fatalf("tag: %v", err)
	}
	gid, err := store.CreateGroup(database, "canary", "", 1)
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	if _, err := store.CreateGroupRule(database, gid, "both", "^"+nodeName+"$", "env", "prod", 0, true); err != nil {
		t.Fatalf("create rule: %v", err)
	}
}

func adminGroupReq(t *testing.T, database *sql.DB, method, url, token string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(method, url, nil)
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	return req
}

// seedNonAdminToken creates a "user"-role API token without re-creating the auth
// tables (which setupOrphanedDB already created via testutil.SeedAPIToken).
func seedNonAdminToken(t *testing.T, database *sql.DB) string {
	t.Helper()
	res, err := database.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role) VALUES (?, ?, ?, ?, ?)`,
		"Test", "User", "test@user.local", "x", "user")
	if err != nil {
		t.Fatalf("insert non-admin user: %v", err)
	}
	userId, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("last insert id: %v", err)
	}
	token, err := store.GenerateAPIToken()
	if err != nil {
		t.Fatalf("generate token: %v", err)
	}
	if err := store.StoreAPIToken(database, userId, token, "test", store.APITokenEnd(365)); err != nil {
		t.Fatalf("store token: %v", err)
	}
	return token
}

// TestOrphanedGroupGetHandler verifies the built-in "Orphaned" group: it lists
// the nodes whose effective group is nil, is marked Orphaned and has id 0.
func TestOrphanedGroupGetHandler(t *testing.T) {
	database, token := setupOrphanedDB(t)
	seedGroupedAgent(t, database, "a1", "SRV-01")
	seedOrphanedGroup(t, database, "a2", "db-01")
	seedOrphanedGroup(t, database, "a3", "db-02")

	w := httptest.NewRecorder()
	OrphanedGroupGetHandler(store.NewGroupStore(database, ""))(w, adminGroupReq(t, database, http.MethodGet, "/api/v1/groups/orphaned", token))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body=%s)", w.Code, w.Body.String())
	}
	var g schema.Group
	if err := json.Unmarshal(w.Body.Bytes(), &g); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if g.ID != 0 || !g.Orphaned || g.Name != "Orphaned" || g.MemberCount != 2 {
		t.Fatalf("unexpected orphaned group: %+v", g)
	}
}

// TestOrphanedMembersListHandler verifies the orphaned members are only the
// nodes with no effective group (not the grouped ones), and the endpoint is
// admin-only.
func TestOrphanedMembersListHandler(t *testing.T) {
	database, token := setupOrphanedDB(t)
	seedGroupedAgent(t, database, "a1", "SRV-01")
	seedOrphanedGroup(t, database, "a2", "db-01")
	seedOrphanedGroup(t, database, "a3", "db-02")

	w := httptest.NewRecorder()
	OrphanedMembersListHandler(store.NewGroupStore(database, ""))(w, adminGroupReq(t, database, http.MethodGet, "/api/v1/groups/orphaned/members", token))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body=%s)", w.Code, w.Body.String())
	}
	var members []schema.GroupAssignment
	if err := json.Unmarshal(w.Body.Bytes(), &members); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(members) != 2 {
		t.Fatalf("expected 2 orphaned members, got %d (%+v)", len(members), members)
	}
	for _, m := range members {
		if m.AgentID == "a1" {
			t.Fatalf("grouped node a1 must not appear in orphaned members: %+v", members)
		}
		if m.GroupName != "Orphaned" {
			t.Fatalf("orphaned member group_name = %q, want Orphaned", m.GroupName)
		}
	}

	// Non-admin forbidden.
	nonAdminToken := seedNonAdminToken(t, database)
	w2 := httptest.NewRecorder()
	OrphanedMembersListHandler(store.NewGroupStore(database, ""))(w2, adminGroupReq(t, database, http.MethodGet, "/api/v1/groups/orphaned/members", nonAdminToken))
	if w2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin, got %d", w2.Code)
	}
}

// TestListAgentsDataTable_OrphanedFilter verifies that ?group=orphaned returns
// only the nodes whose effective group is nil, and that every row carries a
// group_name (the resolved group, or Orphaned).
func TestListAgentsDataTable_OrphanedFilter(t *testing.T) {
	database, _ := setupOrphanedDB(t)
	seedGroupedAgent(t, database, "a1", "SRV-01")
	seedOrphanedGroup(t, database, "a2", "db-01")
	seedOrphanedGroup(t, database, "a3", "db-02")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/agents?draw=1&start=0&length=25&group=orphaned", nil)
	w := httptest.NewRecorder()
	ListAgentsDataTableHandler(database)(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body=%s)", w.Code, w.Body.String())
	}
	var resp struct {
		RecordsFiltered int `json:"recordsFiltered"`
		Data            []struct {
			AgentID   string `json:"agent_id"`
			NodeName  string `json:"node_name"`
			GroupName string `json:"group_name"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.RecordsFiltered != 2 || len(resp.Data) != 2 {
		t.Fatalf("expected 2 orphaned rows, got filtered=%d rows=%d", resp.RecordsFiltered, len(resp.Data))
	}
	for _, row := range resp.Data {
		if row.AgentID == "a1" {
			t.Fatalf("grouped node a1 must not appear in orphaned filter: %+v", resp.Data)
		}
		if row.GroupName != "Orphaned" {
			t.Fatalf("orphaned row group_name = %q, want Orphaned", row.GroupName)
		}
	}
}
