package api

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"

	_ "modernc.org/sqlite"
)

// setupAgentConfigsTestDB creates an in-memory SQLite DB with the tables the
// POST/DELETE /api/v1/agents/{id}/configs handler touches: agents (base), the
// agent_configurations link, and the audit table written on every change.
// It also wires db.Shared() and the sqlite driver (required by InsertAudit).
func setupAgentConfigsTestDB(t *testing.T) *sql.DB {
	t.Helper()
	database := testutil.SetupAgentsDB(t)
	stmts := []string{
		`ALTER TABLE agents ADD COLUMN applied_config_checksum TEXT`,
		`CREATE TABLE configuration_model (id INTEGER PRIMARY KEY, name TEXT, mof_file BLOB, mof_sha256 TEXT)`,
		`CREATE TABLE agent_configurations (
			agent_id TEXT,
			configuration_name TEXT,
			PRIMARY KEY (agent_id, configuration_name)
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
	testutil.InjectShared(t, database, false)
	config.Current.Database.Driver = "sqlite"
	return database
}

func seedAgentConfig(t *testing.T, database *sql.DB, agentID, configName string) {
	t.Helper()
	if _, err := database.Exec(`INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`, agentID, configName); err != nil {
		t.Fatalf("seed agent config: %v", err)
	}
}

func countAgentConfigs(t *testing.T, database *sql.DB, agentID, configName string) int {
	t.Helper()
	var n int
	if err := database.QueryRow(`SELECT COUNT(*) FROM agent_configurations WHERE agent_id = ? AND configuration_name = ?`, agentID, configName).Scan(&n); err != nil {
		t.Fatalf("count agent configs: %v", err)
	}
	return n
}

// securite: a non-admin user (role "user") must be refused 403 on both POST and
// DELETE, and no audit row may be written.
func TestAgentConfigsHandler_NonAdminForbidden(t *testing.T) {
	database := setupAgentConfigsTestDB(t)
	token := testutil.SeedAPIToken(t, database, "user")
	const agentID = "agent-1"
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name) VALUES (?, ?)`, agentID, "NODE"); err != nil {
		t.Fatalf("seed agent: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/"+agentID+"/configs", strings.NewReader(`{"configuration_name":"prod"}`))
	req.SetPathValue("id", agentID)
	req.Header.Set("Authorization", "Token "+token)
	rec := httptest.NewRecorder()
	AgentConfigsAPIHandlerPostDelete(database)(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST expected 403, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodDelete, "/api/v1/agents/"+agentID+"/configs", strings.NewReader(`{"configuration_name":"prod"}`))
	req.SetPathValue("id", agentID)
	req.Header.Set("Authorization", "Token "+token)
	rec = httptest.NewRecorder()
	AgentConfigsAPIHandlerPostDelete(database)(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("DELETE expected 403, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	if countAgentConfigs(t, database, agentID, "prod") != 0 {
		t.Fatalf("non-admin must not create/remove a config link")
	}
	var audits int
	if err := database.QueryRow(`SELECT COUNT(*) FROM audit`).Scan(&audits); err != nil {
		t.Fatalf("count audit: %v", err)
	}
	if audits != 0 {
		t.Fatalf("expected no audit row for forbidden requests, got %d", audits)
	}
}

func TestAgentConfigsHandler_AdminAssignAndAudit(t *testing.T) {
	database := setupAgentConfigsTestDB(t)
	token := testutil.SeedAPIToken(t, database, "admin")
	const actorEmail = "test@admin.local"
	const agentID = "agent-1"
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name) VALUES (?, ?)`, agentID, "NODE"); err != nil {
		t.Fatalf("seed agent: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/"+agentID+"/configs", strings.NewReader(`{"configuration_name":"prod"}`))
	req.SetPathValue("id", agentID)
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", actorEmail))
	rec := httptest.NewRecorder()
	AgentConfigsAPIHandlerPostDelete(database)(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	if countAgentConfigs(t, database, agentID, "prod") != 1 {
		t.Fatalf("expected config link to be created")
	}

	var userEmail, action, target, details string
	if err := database.QueryRow(`SELECT user_email, action, target, details FROM audit ORDER BY id DESC LIMIT 1`).Scan(&userEmail, &action, &target, &details); err != nil {
		t.Fatalf("query audit: %v", err)
	}
	if action != "agent.configuration.assign" {
		t.Fatalf("expected action 'agent.configuration.assign', got %q", action)
	}
	if target != "agent" {
		t.Fatalf("expected target 'agent', got %q", target)
	}
	if userEmail != actorEmail {
		t.Fatalf("expected actor %q, got %q", actorEmail, userEmail)
	}
	if !strings.Contains(details, "prod") || !strings.Contains(details, agentID) {
		t.Fatalf("expected audit to mention config and agent, got details %q", details)
	}
}

func TestAgentConfigsHandler_AdminUnassignAndAudit(t *testing.T) {
	database := setupAgentConfigsTestDB(t)
	token := testutil.SeedAPIToken(t, database, "admin")
	const actorEmail = "test@admin.local"
	const agentID = "agent-1"
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name) VALUES (?, ?)`, agentID, "NODE"); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	seedAgentConfig(t, database, agentID, "prod")

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/agents/"+agentID+"/configs", strings.NewReader(`{"configuration_name":"prod"}`))
	req.SetPathValue("id", agentID)
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", actorEmail))
	rec := httptest.NewRecorder()
	AgentConfigsAPIHandlerPostDelete(database)(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	if countAgentConfigs(t, database, agentID, "prod") != 0 {
		t.Fatalf("expected config link to be removed")
	}

	var userEmail, action, details string
	if err := database.QueryRow(`SELECT user_email, action, details FROM audit ORDER BY id DESC LIMIT 1`).Scan(&userEmail, &action, &details); err != nil {
		t.Fatalf("query audit: %v", err)
	}
	if action != "agent.configuration.unassign" {
		t.Fatalf("expected action 'agent.configuration.unassign', got %q", action)
	}
	if userEmail != actorEmail {
		t.Fatalf("expected actor %q, got %q", actorEmail, userEmail)
	}
	if !strings.Contains(details, "prod") || !strings.Contains(details, agentID) {
		t.Fatalf("expected audit to mention config and agent, got details %q", details)
	}
}

// TestAgentConfigsHandler_MissingConfigName: a missing/blank configuration name
// is rejected with 400 before any write (and the admin check still applies).
func TestAgentConfigsHandler_MissingConfigName(t *testing.T) {
	database := setupAgentConfigsTestDB(t)
	token := testutil.SeedAPIToken(t, database, "admin")
	const agentID = "agent-1"
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name) VALUES (?, ?)`, agentID, "NODE"); err != nil {
		t.Fatalf("seed agent: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/"+agentID+"/configs", strings.NewReader(`{"configuration_name":""}`))
	req.SetPathValue("id", agentID)
	req.Header.Set("Authorization", "Token "+token)
	rec := httptest.NewRecorder()
	AgentConfigsAPIHandlerPostDelete(database)(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for blank config name, got %d", rec.Code)
	}
	if countAgentConfigs(t, database, agentID, "") != 0 {
		t.Fatalf("blank config name must not create a row")
	}
}

// addDscSettingsRevision adds the dsc_settings.config_revision counter so the
// assign/unassign path can bump it (R10). Without the table the bump is a no-op
// (missing table), so this makes the revision observable.
func addDscSettingsRevision(t *testing.T, database *sql.DB) {
	t.Helper()
	if _, err := database.Exec(`CREATE TABLE dsc_settings (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		config_revision INTEGER NOT NULL DEFAULT 0
	)`); err != nil {
		t.Fatalf("create dsc_settings: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO dsc_settings (id, config_revision) VALUES (1, 0)`); err != nil {
		t.Fatalf("seed dsc_settings: %v", err)
	}
}

func readConfigRevision(t *testing.T, database *sql.DB) int64 {
	t.Helper()
	var rev int64
	if err := database.QueryRow(`SELECT config_revision FROM dsc_settings WHERE id = 1`).Scan(&rev); err != nil {
		t.Fatalf("read config_revision: %v", err)
	}
	return rev
}

// TestAgentConfigsHandler_AssignUnassignBumpConfigRevision verifies the
// assign/unassign path bumps the config revision atomically with the link write
// (R10), so a config-set change is committed together with an invalidating bump
// — never one without the other.
func TestAgentConfigsHandler_AssignUnassignBumpConfigRevision(t *testing.T) {
	database := setupAgentConfigsTestDB(t)
	token := testutil.SeedAPIToken(t, database, "admin")
	const agentID = "agent-1"
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name) VALUES (?, ?)`, agentID, "NODE"); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	addDscSettingsRevision(t, database)
	if rev := readConfigRevision(t, database); rev != 0 {
		t.Fatalf("expected revision 0 before assign, got %d", rev)
	}

	// Assign -> link created AND revision bumped to 1.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/"+agentID+"/configs", strings.NewReader(`{"configuration_name":"prod"}`))
	req.SetPathValue("id", agentID)
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "test@admin.local"))
	rec := httptest.NewRecorder()
	AgentConfigsAPIHandlerPostDelete(database)(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	if countAgentConfigs(t, database, agentID, "prod") != 1 {
		t.Fatalf("expected config link created")
	}
	if rev := readConfigRevision(t, database); rev != 1 {
		t.Fatalf("expected revision 1 after assign, got %d", rev)
	}

	// Unassign -> link removed AND revision bumped to 2.
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/agents/"+agentID+"/configs", strings.NewReader(`{"configuration_name":"prod"}`))
	req.SetPathValue("id", agentID)
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "test@admin.local"))
	rec = httptest.NewRecorder()
	AgentConfigsAPIHandlerPostDelete(database)(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	if countAgentConfigs(t, database, agentID, "prod") != 0 {
		t.Fatalf("expected config link removed")
	}
	if rev := readConfigRevision(t, database); rev != 2 {
		t.Fatalf("expected revision 2 after unassign, got %d", rev)
	}
}
