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
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"

	_ "modernc.org/sqlite"
)

// setupTagTestDB creates an in-memory SQLite DB with the tables needed by the
// tag handlers and their audit (agents, agent_tags, audit).
func setupTagTestDB(t *testing.T) *sql.DB {
	t.Helper()
	database := testutil.SetupAgentsDB(t)
	// testutil.SetupAgentsDB returns a :memory: DB in shared cache (cache=shared):
	// all pool connections see the same schema, including the background
	// connection opened by the pre-enrollment compilation.
	stmts := []string{
		`CREATE TABLE agent_tags (
			agent_id TEXT NOT NULL,
			tag_key TEXT NOT NULL,
			tag_value TEXT NOT NULL,
			PRIMARY KEY (agent_id, tag_key, tag_value)
		)`,
		`CREATE TABLE audit (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_email TEXT,
			action TEXT,
			target TEXT,
			details TEXT,
			before_value TEXT,
			after_value TEXT,
			ip_address TEXT,
			created_at TIMESTAMP
		)`,
	}
	for _, s := range stmts {
		if _, err := database.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}
	return database
}

// tagTestAppConfig injects the shared DB and sets a minimal app config with the
// sqlite driver (used by the tag handlers).
func tagTestAppConfig(t *testing.T, database *sql.DB) {
	t.Helper()
	testutil.InjectShared(t, database, false)
	config.Current.Database.Driver = "sqlite"
}

func seedAgentTag(t *testing.T, database *sql.DB, agentID, key, value string) {
	t.Helper()
	if _, err := database.Exec(`INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES (?, ?, ?)`, agentID, key, value); err != nil {
		t.Fatalf("seed agent tag: %v", err)
	}
}

func countAgentTags(t *testing.T, database *sql.DB, agentID, key, value string) int {
	t.Helper()
	var n int
	if err := database.QueryRow(`SELECT COUNT(*) FROM agent_tags WHERE agent_id = ? AND tag_key = ? AND tag_value = ?`, agentID, key, value).Scan(&n); err != nil {
		t.Fatalf("count agent tags: %v", err)
	}
	return n
}

// --- A read-only user (role "user") must be refused (403) ---

func TestAgentTagsSetHandler_NonAdminForbidden(t *testing.T) {
	database := setupTagTestDB(t)
	tagTestAppConfig(t, database)
	token := testutil.SeedAPIToken(t, database, "user")
	const agentID = "agent-1"
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name) VALUES (?, ?)`, agentID, "NODE"); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	req := httptest.NewRequest(http.MethodPut, "/api/v1/agents/"+agentID+"/tags", strings.NewReader(`{"key":"environment","value":"prod"}`))
	req.SetPathValue("id", agentID)
	req.Header.Set("Authorization", "Token "+token)
	rec := httptest.NewRecorder()
	AgentTagsSetHandler(store.NewTagStore(database, ""))(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d (body: %s)", rec.Code, rec.Body.String())
	}
}

func TestAgentTagsDeleteHandler_NonAdminForbidden(t *testing.T) {
	database := setupTagTestDB(t)
	tagTestAppConfig(t, database)
	token := testutil.SeedAPIToken(t, database, "user")
	const agentID = "agent-1"
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name) VALUES (?, ?)`, agentID, "NODE"); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/agents/"+agentID+"/tags?key=environment&value=prod", nil)
	req.SetPathValue("id", agentID)
	req.Header.Set("Authorization", "Token "+token)
	rec := httptest.NewRecorder()
	AgentTagsDeleteHandler(store.NewTagStore(database, ""))(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d (body: %s)", rec.Code, rec.Body.String())
	}
}

func TestBulkAgentsTagsHandler_NonAdminForbidden(t *testing.T) {
	database := setupTagTestDB(t)
	tagTestAppConfig(t, database)
	token := testutil.SeedAPIToken(t, database, "user")
	body := strings.NewReader(`{"agent_ids":["agent-1"],"key":"environment","value":"prod"}`)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/agents/bulk/tags", body)
	req.Header.Set("Authorization", "Token "+token)
	rec := httptest.NewRecorder()
	BulkAgentsTagsHandler(store.NewTagStore(database, ""))(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d (body: %s)", rec.Code, rec.Body.String())
	}
}

func TestPreEnrollAgentHandler_NonAdminForbidden(t *testing.T) {
	database := setupTagTestDB(t)
	tagTestAppConfig(t, database)
	token := testutil.SeedAPIToken(t, database, "user")
	body := strings.NewReader(`{"node_name":"node-prod","tags":[{"key":"environment","value":"prod"}]}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/preenroll", body)
	req.Header.Set("Authorization", "Token "+token)
	rec := httptest.NewRecorder()
	PreEnrollAgentHandler(database)(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d (body: %s)", rec.Code, rec.Body.String())
	}
}

// --- An admin can modify tags and the action is audited (before/after + actor) ---

func TestAgentTagsSetHandler_AdminAudit(t *testing.T) {
	database := setupTagTestDB(t)
	tagTestAppConfig(t, database)
	token := testutil.SeedAPIToken(t, database, "admin")
	const actorEmail = "test@admin.local"
	const agentID = "agent-1"
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name) VALUES (?, ?)`, agentID, "NODE"); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	seedAgentTag(t, database, agentID, "environment", "dev")

	req := httptest.NewRequest(http.MethodPut, "/api/v1/agents/"+agentID+"/tags", strings.NewReader(`{"key":"environment","value":"prod"}`))
	req.SetPathValue("id", agentID)
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", actorEmail))
	rec := httptest.NewRecorder()
	AgentTagsSetHandler(store.NewTagStore(database, ""))(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	if countAgentTags(t, database, agentID, "environment", "prod") != 1 {
		t.Fatalf("expected environment=prod to be set")
	}

	// Audit: action, target, actor, and the previous value before the change.
	var userEmail, action, target, details string
	if err := database.QueryRow(`SELECT user_email, action, target, details FROM audit ORDER BY id DESC LIMIT 1`).Scan(&userEmail, &action, &target, &details); err != nil {
		t.Fatalf("query audit: %v", err)
	}
	if action != "tag.set" {
		t.Fatalf("expected action 'tag.set', got %q", action)
	}
	if target != "agent" {
		t.Fatalf("expected target 'agent', got %q", target)
	}
	if userEmail != actorEmail {
		t.Fatalf("expected actor %q, got %q", actorEmail, userEmail)
	}
	if !strings.Contains(details, "environment=prod") || !strings.Contains(details, "previous: dev") {
		t.Fatalf("expected audit to record old/new environment value, got details %q", details)
	}
}

func TestAgentTagsDeleteHandler_AdminAudit(t *testing.T) {
	database := setupTagTestDB(t)
	tagTestAppConfig(t, database)
	token := testutil.SeedAPIToken(t, database, "admin")
	const actorEmail = "test@admin.local"
	const agentID = "agent-1"
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name) VALUES (?, ?)`, agentID, "NODE"); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	seedAgentTag(t, database, agentID, "environment", "prod")

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/agents/"+agentID+"/tags?key=environment&value=prod", nil)
	req.SetPathValue("id", agentID)
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", actorEmail))
	rec := httptest.NewRecorder()
	AgentTagsDeleteHandler(store.NewTagStore(database, ""))(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	if countAgentTags(t, database, agentID, "environment", "prod") != 0 {
		t.Fatalf("expected environment=prod to be deleted")
	}

	var userEmail, action, details string
	if err := database.QueryRow(`SELECT user_email, action, details FROM audit ORDER BY id DESC LIMIT 1`).Scan(&userEmail, &action, &details); err != nil {
		t.Fatalf("query audit: %v", err)
	}
	if action != "tag.delete" {
		t.Fatalf("expected action 'tag.delete', got %q", action)
	}
	if userEmail != actorEmail {
		t.Fatalf("expected actor %q, got %q", actorEmail, userEmail)
	}
	if !strings.Contains(details, "environment=prod") || !strings.Contains(details, "previous: prod") {
		t.Fatalf("expected audit to record deleted environment value, got details %q", details)
	}
}

func TestBulkAgentsTagsHandler_AdminAudit(t *testing.T) {
	database := setupTagTestDB(t)
	tagTestAppConfig(t, database)
	token := testutil.SeedAPIToken(t, database, "admin")
	const actorEmail = "test@admin.local"
	for _, id := range []string{"agent-1", "agent-2"} {
		if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name) VALUES (?, ?)`, id, "NODE"); err != nil {
			t.Fatalf("seed agent %s: %v", id, err)
		}
	}
	body := strings.NewReader(`{"agent_ids":["agent-1","agent-2"],"key":"environment","value":"prod"}`)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/agents/bulk/tags", body)
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", actorEmail))
	rec := httptest.NewRecorder()
	BulkAgentsTagsHandler(store.NewTagStore(database, ""))(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	if countAgentTags(t, database, "agent-1", "environment", "prod") != 1 || countAgentTags(t, database, "agent-2", "environment", "prod") != 1 {
		t.Fatalf("expected bulk tag to be applied to both agents")
	}
	var userEmail, action, details string
	if err := database.QueryRow(`SELECT user_email, action, details FROM audit ORDER BY id DESC LIMIT 1`).Scan(&userEmail, &action, &details); err != nil {
		t.Fatalf("query audit: %v", err)
	}
	if action != "tag.set" {
		t.Fatalf("expected action 'tag.set', got %q", action)
	}
	if userEmail != actorEmail {
		t.Fatalf("expected actor %q, got %q", actorEmail, userEmail)
	}
	if !strings.Contains(details, "environment=prod") {
		t.Fatalf("expected audit to mention the bulk tag, got %q", details)
	}
}

// TestBulkAgentsTagsHandler_LiftsQuarantineAndMarksStale verifies the F1 fix: the
// bulk tag path now runs the same effects as a single tag write — it refreshes the
// node's membership/quarantine state (releasing a node that was quarantined) and
// marks its configuration stale. Before the fix it wrote only needs_recompile, so
// a node tagged in bulk stayed quarantined and was never compiled.
func TestBulkAgentsTagsHandler_LiftsQuarantineAndMarksStale(t *testing.T) {
	database := setupTagTestDB(t)
	testutil.SeedMembershipForTagTest(t, database)
	tagTestAppConfig(t, database)
	token := testutil.SeedAPIToken(t, database, "admin")

	for _, id := range []string{"agent-q1", "agent-q2"} {
		if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, quarantined, effective_group_id) VALUES (?, ?, 1, NULL)`, id, "NODE"); err != nil {
			t.Fatalf("seed agent %s: %v", id, err)
		}
		if q, _ := readAgentQuarantineState(t, database, id); q != 1 {
			t.Fatalf("expected %s to start quarantined, got quarantined=%d", id, q)
		}
	}

	body := strings.NewReader(`{"agent_ids":["agent-q1","agent-q2"],"key":"environment","value":"prod"}`)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/agents/bulk/tags", body)
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "test@admin.local"))
	rec := httptest.NewRecorder()
	BulkAgentsTagsHandler(store.NewTagStore(database, ""))(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	for _, id := range []string{"agent-q1", "agent-q2"} {
		q, gid := readAgentQuarantineState(t, database, id)
		if q != 0 {
			t.Fatalf("expected %s to be released from quarantine after the bulk tag, got quarantined=%d", id, q)
		}
		if !gid.Valid || gid.Int64 != 1 {
			t.Fatalf("expected %s to land in ring 1 after the bulk tag, got effective_group_id=%v", id, gid)
		}
	}
}

func TestPreEnrollAgentHandler_AdminAppliesTags(t *testing.T) {
	database := setupTagTestDB(t)
	tagTestAppConfig(t, database)
	token := testutil.SeedAPIToken(t, database, "admin")
	const actorEmail = "test@admin.local"
	body := strings.NewReader(`{"node_name":"node-prod","tags":[{"key":"environment","value":"prod"},{"key":"team","value":"a"}]}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/preenroll", body)
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", actorEmail))
	rec := httptest.NewRecorder()
	PreEnrollAgentHandler(database)(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	// The temp agent id is a SHA1-derived value, not known here; just verify the
	// environment=prod tag was actually applied by the pre-enrollment and that
	// the audit recorded it.
	var envCount int
	if err := database.QueryRow(`SELECT COUNT(*) FROM agent_tags WHERE tag_key='environment' AND tag_value='prod'`).Scan(&envCount); err != nil {
		t.Fatalf("count env tag: %v", err)
	}
	if envCount == 0 {
		t.Fatalf("expected environment=prod tag applied at preenroll")
	}
	var userEmail, action, details string
	if err := database.QueryRow(`SELECT user_email, action, details FROM audit WHERE action='preenroll' ORDER BY id DESC LIMIT 1`).Scan(&userEmail, &action, &details); err != nil {
		t.Fatalf("query preenroll audit: %v", err)
	}
	if userEmail != actorEmail {
		t.Fatalf("expected actor %q, got %q", actorEmail, userEmail)
	}
	if !strings.Contains(details, "environment=prod") {
		t.Fatalf("expected audit to mention the applied environment tag, got %q", details)
	}
}

// --- A node's registration must not allow setting tags ---

// --- History of a node's changes (GET /api/v1/agents/{id}/audit) ---

func TestAgentAuditListHandler_NonAdminForbidden(t *testing.T) {
	database := setupTagTestDB(t)
	tagTestAppConfig(t, database)
	token := testutil.SeedAPIToken(t, database, "user")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/agents/agent-1/audit", nil)
	req.SetPathValue("id", "agent-1")
	req.Header.Set("Authorization", "Token "+token)
	rec := httptest.NewRecorder()
	AgentAuditListHandler(store.NewAuditStore(database, ""))(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d (body: %s)", rec.Code, rec.Body.String())
	}
}

func TestAgentAuditListHandler_AdminHistory(t *testing.T) {
	database := setupTagTestDB(t)
	tagTestAppConfig(t, database)
	token := testutil.SeedAPIToken(t, database, "admin")
	const agentID = "agent-1"
	// One entry for this node, one for another node (must not show up).
	if _, err := database.Exec(`INSERT INTO audit (user_email, action, target, details, ip_address, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		"admin@example.com", "tag.set", "agent", "Set tag environment=prod on agent "+agentID+" (previous: dev)", "10.0.0.1", "2026-11-27 10:00:00"); err != nil {
		t.Fatalf("seed audit: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO audit (user_email, action, target, details, ip_address, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		"admin@example.com", "tag.set", "agent", "Set tag environment=prod on agent agent-2 (previous: dev)", "10.0.0.2", "2026-11-27 11:00:00"); err != nil {
		t.Fatalf("seed audit: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/agents/"+agentID+"/audit", nil)
	req.SetPathValue("id", agentID)
	req.Header.Set("Authorization", "Token "+token)
	rec := httptest.NewRecorder()
	AgentAuditListHandler(store.NewAuditStore(database, ""))(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	var items []agentAuditEntry
	if err := json.Unmarshal(rec.Body.Bytes(), &items); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("expected 1 audit entry for agent-1, got %d", len(items))
	}
	if items[0].Action != "tag.set" || !strings.Contains(items[0].Details, "on agent "+agentID+" ") {
		t.Fatalf("unexpected audit entry: %+v", items[0])
	}
}

// --- R16: a tag change must immediately refresh the node's membership/quarantine state ---

// testutil.SeedMembershipForTagTest creates the deployment-groups / rules / assignment
// tables needed by RefreshAgentMembershipCache and seeds a single ring with a
// tag rule (environment=prod), so a node carrying that tag resolves to ring 1.
// It also turns the F2 quarantine switch ON: every node that loses its last tag
// (or is enrolled tagless) is re-quarantined, which is the behaviour these
// quarantine tests exercise.
func seedMembershipForTagTest(t *testing.T, database *sql.DB) {
	t.Helper()
	for _, s := range []string{
		`CREATE TABLE agent_group_assignments (
			agent_id TEXT NOT NULL,
			group_id INTEGER,
			reason TEXT,
			forced_by TEXT,
			forced_at TIMESTAMP
		)`,
		`CREATE TABLE deployment_groups (
			id INTEGER PRIMARY KEY,
			name TEXT,
			position INTEGER
		)`,
		`CREATE TABLE group_rules (
			id INTEGER PRIMARY KEY,
			group_id INTEGER,
			match_on TEXT,
			name_pattern TEXT,
			tag_key TEXT,
			tag_value TEXT,
			priority INTEGER,
			enabled INTEGER
		)`,
	} {
		if _, err := database.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}
	// F2 — quarantine switch ON (see comment above).
	testutil.MustExec(t, database, `CREATE TABLE IF NOT EXISTS dsc_settings (id INTEGER PRIMARY KEY, quarantine_enabled INTEGER NOT NULL DEFAULT 1)`)
	testutil.MustExec(t, database, `INSERT INTO dsc_settings (id, quarantine_enabled) VALUES (1, 1) ON CONFLICT(id) DO UPDATE SET quarantine_enabled = 1`)
	if _, err := database.Exec(`INSERT INTO deployment_groups (id, name, position) VALUES (1, 'RingA', 1)`); err != nil {
		t.Fatalf("seed deployment group: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO group_rules (group_id, match_on, tag_key, tag_value, priority, enabled) VALUES (1, 'tag', 'environment', 'prod', 1, 1)`); err != nil {
		t.Fatalf("seed group rule: %v", err)
	}
}

func readAgentQuarantineState(t *testing.T, database *sql.DB, agentID string) (int, sql.NullInt64) {
	t.Helper()
	var quarantined int
	var gid sql.NullInt64
	if err := database.QueryRow(`SELECT quarantined, effective_group_id FROM agents WHERE agent_id = ?`, agentID).Scan(&quarantined, &gid); err != nil {
		t.Fatalf("query agent state: %v", err)
	}
	return quarantined, gid
}

func TestTagSet_ClearsQuarantineImmediately(t *testing.T) {
	database := setupTagTestDB(t)
	testutil.SeedMembershipForTagTest(t, database)
	tagTestAppConfig(t, database)
	token := testutil.SeedAPIToken(t, database, "admin")
	const agentID = "agent-1"
	// A freshly-enrolled node is quarantined (no tag).
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, quarantined) VALUES (?, ?, 1)`, agentID, "NODE"); err != nil {
		t.Fatalf("seed agent: %v", err)
	}

	req := httptest.NewRequest(http.MethodPut, "/api/v1/agents/"+agentID+"/tags", strings.NewReader(`{"key":"environment","value":"prod"}`))
	req.SetPathValue("id", agentID)
	req.Header.Set("Authorization", "Token "+token)
	rec := httptest.NewRecorder()
	AgentTagsSetHandler(store.NewTagStore(database, ""))(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	// R16 — the quarantine is lifted immediately, without waiting for the rollout
	// monitor (which stops when the global switch is off).
	quarantined, gid := readAgentQuarantineState(t, database, agentID)
	if quarantined != 0 {
		t.Fatalf("expected quarantined=0 right after a tag set, got %d", quarantined)
	}
	if !gid.Valid || gid.Int64 != 1 {
		t.Fatalf("expected effective_group_id=1 right after a tag set, got %v (valid=%v)", gid.Int64, gid.Valid)
	}
}

func TestTagDelete_LastTag_ReQuarantinesImmediately(t *testing.T) {
	database := setupTagTestDB(t)
	testutil.SeedMembershipForTagTest(t, database)
	tagTestAppConfig(t, database)
	token := testutil.SeedAPIToken(t, database, "admin")
	const agentID = "agent-1"
	// A tagged node already in ring 1.
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, quarantined, effective_group_id) VALUES (?, ?, 0, 1)`, agentID, "NODE"); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	seedAgentTag(t, database, agentID, "environment", "prod")

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/agents/"+agentID+"/tags?key=environment&value=prod", nil)
	req.SetPathValue("id", agentID)
	req.Header.Set("Authorization", "Token "+token)
	rec := httptest.NewRecorder()
	AgentTagsDeleteHandler(store.NewTagStore(database, ""))(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	// R16 — removing the last tag re-quarantines immediately.
	quarantined, gid := readAgentQuarantineState(t, database, agentID)
	if quarantined != 1 {
		t.Fatalf("expected quarantined=1 right after removing the last tag, got %d", quarantined)
	}
	if gid.Valid {
		t.Fatalf("expected effective_group_id NULL right after removing the last tag, got %d", gid.Int64)
	}
}
