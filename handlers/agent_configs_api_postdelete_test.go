package handlers

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
)

// setupAgentConfigsTestDB creates an in-memory SQLite DB with the tables the
// POST/DELETE /api/v1/agents/{id}/configs handler touches: agents (base), the
// agent_configurations link, and the audit table written on every change.
// It also wires db.Shared() and the sqlite driver (required by InsertAudit).
func setupAgentConfigsTestDB(t *testing.T) *sql.DB {
	t.Helper()
	database := setupAgentsDB(t)
	stmts := []string{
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
	injectShared(t, database, false)
	global.AppConfig.Database.Driver = "sqlite"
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
	token := seedAPIToken(t, database, "user")
	const agentID = "agent-1"
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name) VALUES (?, ?)`, agentID, "NODE"); err != nil {
		t.Fatalf("seed agent: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/"+agentID+"/configs", strings.NewReader(`{"configuration_name":"prod"}`))
	req.SetPathValue("id", agentID)
	req.Header.Set("Authorization", "Token "+token)
	rec := httptest.NewRecorder()
	AgentConfigsAPIHandlerPostDelete(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST expected 403, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodDelete, "/api/v1/agents/"+agentID+"/configs", strings.NewReader(`{"configuration_name":"prod"}`))
	req.SetPathValue("id", agentID)
	req.Header.Set("Authorization", "Token "+token)
	rec = httptest.NewRecorder()
	AgentConfigsAPIHandlerPostDelete(rec, req)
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
	token := seedAPIToken(t, database, "admin")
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
	AgentConfigsAPIHandlerPostDelete(rec, req)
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
	token := seedAPIToken(t, database, "admin")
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
	AgentConfigsAPIHandlerPostDelete(rec, req)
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
	token := seedAPIToken(t, database, "admin")
	const agentID = "agent-1"
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name) VALUES (?, ?)`, agentID, "NODE"); err != nil {
		t.Fatalf("seed agent: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/"+agentID+"/configs", strings.NewReader(`{"configuration_name":""}`))
	req.SetPathValue("id", agentID)
	req.Header.Set("Authorization", "Token "+token)
	rec := httptest.NewRecorder()
	AgentConfigsAPIHandlerPostDelete(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for blank config name, got %d", rec.Code)
	}
	if countAgentConfigs(t, database, agentID, "") != 0 {
		t.Fatalf("blank config name must not create a row")
	}
}
