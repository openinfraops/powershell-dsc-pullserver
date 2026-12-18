package handlers

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
)

// setupTagTestDB creates an in-memory SQLite DB with the tables needed by the
// tag handlers and their audit (agents, agent_tags, audit).
func setupTagTestDB(t *testing.T) *sql.DB {
	t.Helper()
	database := setupAgentsDB(t)
	// setupAgentsDB returns a :memory: DB in shared cache (cache=shared):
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
	injectShared(t, database, false)
	global.AppConfig.Database.Driver = "sqlite"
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
	token := seedAPIToken(t, database, "user")
	const agentID = "agent-1"
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name) VALUES (?, ?)`, agentID, "NODE"); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	req := httptest.NewRequest(http.MethodPut, "/api/v1/agents/"+agentID+"/tags", strings.NewReader(`{"key":"environment","value":"prod"}`))
	req.SetPathValue("id", agentID)
	req.Header.Set("Authorization", "Token "+token)
	rec := httptest.NewRecorder()
	AgentTagsSetHandler(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d (body: %s)", rec.Code, rec.Body.String())
	}
}

func TestAgentTagsDeleteHandler_NonAdminForbidden(t *testing.T) {
	database := setupTagTestDB(t)
	tagTestAppConfig(t, database)
	token := seedAPIToken(t, database, "user")
	const agentID = "agent-1"
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name) VALUES (?, ?)`, agentID, "NODE"); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/agents/"+agentID+"/tags?key=environment&value=prod", nil)
	req.SetPathValue("id", agentID)
	req.Header.Set("Authorization", "Token "+token)
	rec := httptest.NewRecorder()
	AgentTagsDeleteHandler(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d (body: %s)", rec.Code, rec.Body.String())
	}
}

func TestBulkAgentsTagsHandler_NonAdminForbidden(t *testing.T) {
	database := setupTagTestDB(t)
	tagTestAppConfig(t, database)
	token := seedAPIToken(t, database, "user")
	body := strings.NewReader(`{"agent_ids":["agent-1"],"key":"environment","value":"prod"}`)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/agents/bulk/tags", body)
	req.Header.Set("Authorization", "Token "+token)
	rec := httptest.NewRecorder()
	BulkAgentsTagsHandler(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d (body: %s)", rec.Code, rec.Body.String())
	}
}

func TestPreEnrollAgentHandler_NonAdminForbidden(t *testing.T) {
	database := setupTagTestDB(t)
	tagTestAppConfig(t, database)
	token := seedAPIToken(t, database, "user")
	body := strings.NewReader(`{"node_name":"node-prod","tags":[{"key":"environment","value":"prod"}]}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/preenroll", body)
	req.Header.Set("Authorization", "Token "+token)
	rec := httptest.NewRecorder()
	PreEnrollAgentHandler(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d (body: %s)", rec.Code, rec.Body.String())
	}
}

// --- An admin can modify tags and the action is audited (before/after + actor) ---

func TestAgentTagsSetHandler_AdminAudit(t *testing.T) {
	database := setupTagTestDB(t)
	tagTestAppConfig(t, database)
	token := seedAPIToken(t, database, "admin")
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
	AgentTagsSetHandler(rec, req)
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
	token := seedAPIToken(t, database, "admin")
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
	AgentTagsDeleteHandler(rec, req)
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
	token := seedAPIToken(t, database, "admin")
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
	BulkAgentsTagsHandler(rec, req)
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

func TestPreEnrollAgentHandler_AdminAppliesTags(t *testing.T) {
	database := setupTagTestDB(t)
	tagTestAppConfig(t, database)
	token := seedAPIToken(t, database, "admin")
	const actorEmail = "test@admin.local"
	body := strings.NewReader(`{"node_name":"node-prod","tags":[{"key":"environment","value":"prod"},{"key":"team","value":"a"}]}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/preenroll", body)
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", actorEmail))
	rec := httptest.NewRecorder()
	PreEnrollAgentHandler(rec, req)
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

func dscRegistrationSignature(body []byte, xmsDate, key string) string {
	h := sha256.Sum256(body)
	bodyHash := base64.StdEncoding.EncodeToString(h[:])
	stringToSign := bodyHash + "\n" + xmsDate
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(stringToSign))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func TestRegisterHandler_CannotSetEnvironmentTag(t *testing.T) {
	database := setupAgentsDB(t)
	for _, s := range []string{
		`CREATE TABLE agent_configurations (agent_id TEXT, configuration_name TEXT)`,
		`CREATE TABLE agent_tags (
			agent_id TEXT NOT NULL,
			tag_key TEXT NOT NULL,
			tag_value TEXT NOT NULL,
			PRIMARY KEY (agent_id, tag_key, tag_value)
		)`,
	} {
		if _, err := database.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}
	tagTestAppConfig(t, database)
	const regKey = "test-registration-key"
	global.AppConfig.DSCPullServer.RegistrationKey = regKey

	const agentID = "11111111-2222-3333-4444-555555555555"
	// The body contains a Tags field (environment=prod) that a node could try to
	// send to self-assign its environment.
	body := []byte(`{
		"AgentInformation":{"NodeName":"node-prod","LCMVersion":"2.0"},
		"RegistrationInformation":{"RegistrationMessageType":"Initial","CertificateInformation":{"Thumbprint":"aabbccddeeff00112233445566778899aabbccdd","Subject":"subj","Issuer":"iss","NotBefore":"2026-01-01T00:00:00Z","NotAfter":"2031-01-01T00:00:00Z"}},
		"Tags":[{"key":"environment","value":"prod"}]
	}`)
	const xmsDate = "2026-11-27T00:00:00Z"
	sig := dscRegistrationSignature(body, xmsDate, regKey)

	req := httptest.NewRequest(http.MethodPost, "/PSDSCPullServer.svc/Nodes(AgentId='"+agentID+"')", strings.NewReader(string(body)))
	req.SetPathValue("node", "Nodes(AgentId='"+agentID+"')")
	req.Header.Set("x-ms-date", xmsDate)
	req.Header.Set("Authorization", "Shared "+sig)

	rec := httptest.NewRecorder()
	RegisterHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	// The node is registered...
	var n int
	if err := database.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = ?`, agentID).Scan(&n); err != nil {
		t.Fatalf("count agents: %v", err)
	}
	if n != 1 {
		t.Fatalf("expected agent %s to be registered", agentID)
	}
	// ...but no environment=prod tag must have been set by the node.
	if err := database.QueryRow(`SELECT COUNT(*) FROM agent_tags WHERE tag_key='environment' AND tag_value='prod'`).Scan(&n); err != nil {
		t.Fatalf("count agent tags: %v", err)
	}
	if n != 0 {
		t.Fatalf("node assigned itself environment=prod at registration (%d rows)", n)
	}
}

// --- History of a node's changes (GET /api/v1/agents/{id}/audit) ---

func TestAgentAuditListHandler_NonAdminForbidden(t *testing.T) {
	database := setupTagTestDB(t)
	tagTestAppConfig(t, database)
	token := seedAPIToken(t, database, "user")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/agents/agent-1/audit", nil)
	req.SetPathValue("id", "agent-1")
	req.Header.Set("Authorization", "Token "+token)
	rec := httptest.NewRecorder()
	AgentAuditListHandler(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d (body: %s)", rec.Code, rec.Body.String())
	}
}

func TestAgentAuditListHandler_AdminHistory(t *testing.T) {
	database := setupTagTestDB(t)
	tagTestAppConfig(t, database)
	token := seedAPIToken(t, database, "admin")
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
	AgentAuditListHandler(rec, req)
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

// seedMembershipForTagTest creates the deployment-groups / rules / assignment
// tables needed by RefreshAgentMembershipCache and seeds a single ring with a
// tag rule (environment=prod), so a node carrying that tag resolves to ring 1.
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
	seedMembershipForTagTest(t, database)
	tagTestAppConfig(t, database)
	token := seedAPIToken(t, database, "admin")
	const agentID = "agent-1"
	// A freshly-enrolled node is quarantined (no tag).
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, quarantined) VALUES (?, ?, 1)`, agentID, "NODE"); err != nil {
		t.Fatalf("seed agent: %v", err)
	}

	req := httptest.NewRequest(http.MethodPut, "/api/v1/agents/"+agentID+"/tags", strings.NewReader(`{"key":"environment","value":"prod"}`))
	req.SetPathValue("id", agentID)
	req.Header.Set("Authorization", "Token "+token)
	rec := httptest.NewRecorder()
	AgentTagsSetHandler(rec, req)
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
	seedMembershipForTagTest(t, database)
	tagTestAppConfig(t, database)
	token := seedAPIToken(t, database, "admin")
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
	AgentTagsDeleteHandler(rec, req)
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
