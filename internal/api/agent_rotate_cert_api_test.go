package api

import (
	"database/sql"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
	"net/http"
	"net/http/httptest"
	"testing"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// createAuthTables creates the users and user_api_tokens tables required by auth.IsAdmin.
func createAuthTables(t *testing.T, dbConn *sql.DB) {
	t.Helper()
	if _, err := dbConn.Exec(`CREATE TABLE users (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		first_name TEXT NOT NULL,
		last_name TEXT NOT NULL,
		email TEXT NOT NULL UNIQUE,
		password_hash TEXT NOT NULL,
		is_active BOOLEAN DEFAULT 1,
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		last_logon_date TIMESTAMP,
		role TEXT DEFAULT 'user',
		source TEXT DEFAULT 'local')`); err != nil {
		t.Fatalf("create users table: %v", err)
	}
	if _, err := dbConn.Exec(`CREATE TABLE user_api_tokens (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id INTEGER NOT NULL,
		token_sha256 TEXT NULL,
		label TEXT,
		is_active BOOLEAN DEFAULT 1,
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		revoked_at TIMESTAMP)`); err != nil {
		t.Fatalf("create user_api_tokens table: %v", err)
	}
}

// testutil.SeedAPIToken creates a user with the given role and associates an active API
// token; returns the plaintext token to place in the Authorization header.
func seedAPIToken(t *testing.T, dbConn *sql.DB, role string) string {
	t.Helper()
	createAuthTables(t, dbConn)
	res, err := dbConn.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role) VALUES (?, ?, ?, ?, ?)`,
		"Test", "User", "test@"+role+".local", "x", role)
	if err != nil {
		t.Fatalf("insert user: %v", err)
	}
	userId, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("last insert id: %v", err)
	}
	token, err := store.GenerateAPIToken()
	if err != nil {
		t.Fatalf("generate token: %v", err)
	}
	// StoreAPIToken persists the token_sha256 digest that CheckAPIToken uses for
	// the single indexed lookup. A legacy token carrying only a bcrypt token_hash
	// would no longer verify, since the bcrypt fallback path was retired.
	if err := store.StoreAPIToken(dbConn, userId, token, "test", store.APITokenEnd(365)); err != nil {
		t.Fatalf("store token: %v", err)
	}
	return token
}

func seedAgent(t *testing.T, dbConn *sql.DB, agentID string, force int) {
	t.Helper()
	if _, err := dbConn.Exec(`INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state, force_cert_rotation) VALUES (?, ?, ?, ?, ?)`,
		agentID, "NODE", "aabbccddeeff00112233445566778899aabbccdd", "compliant", force); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
}

func TestAgentRotateCertificateHandler_Post(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	testutil.InjectShared(t, database, false)
	token := testutil.SeedAPIToken(t, database, "admin")
	const agentID = "09B8DF8D-2A1E-11EE-84B4-005056B8D6BE"
	seedAgent(t, database, agentID, 0)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/"+agentID+"/rotate-certificate", nil)
	req.SetPathValue("id", agentID)
	req.Header.Set("Authorization", "Token "+token)

	rec := httptest.NewRecorder()
	AgentRotateCertificateHandler(database)(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	if got := testutil.ForceFlag(t, database, agentID); got != 1 {
		t.Fatalf("expected force_cert_rotation=1 after POST, got %d", got)
	}
}

func TestAgentRotateCertificateHandler_Delete(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	testutil.InjectShared(t, database, false)
	token := testutil.SeedAPIToken(t, database, "admin")
	const agentID = "09B8DF8D-2A1E-11EE-84B4-005056B8D6BE"
	seedAgent(t, database, agentID, 1)

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/agents/"+agentID+"/rotate-certificate", nil)
	req.SetPathValue("id", agentID)
	req.Header.Set("Authorization", "Token "+token)

	rec := httptest.NewRecorder()
	AgentRotateCertificateHandler(database)(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	if got := testutil.ForceFlag(t, database, agentID); got != 0 {
		t.Fatalf("expected force_cert_rotation=0 after DELETE, got %d", got)
	}
}

func TestAgentRotateCertificateHandler_NonAdminForbidden(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	testutil.InjectShared(t, database, false)
	token := testutil.SeedAPIToken(t, database, "user")
	const agentID = "09B8DF8D-2A1E-11EE-84B4-005056B8D6BE"
	seedAgent(t, database, agentID, 0)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/"+agentID+"/rotate-certificate", nil)
	req.SetPathValue("id", agentID)
	req.Header.Set("Authorization", "Token "+token)

	rec := httptest.NewRecorder()
	AgentRotateCertificateHandler(database)(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin, got %d", rec.Code)
	}
	if got := testutil.ForceFlag(t, database, agentID); got != 0 {
		t.Fatalf("expected force_cert_rotation unchanged (0), got %d", got)
	}
}

func TestAgentRotateCertificateHandler_NoAuthForbidden(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	testutil.InjectShared(t, database, false)
	const agentID = "09B8DF8D-2A1E-11EE-84B4-005056B8D6BE"
	seedAgent(t, database, agentID, 0)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/"+agentID+"/rotate-certificate", nil)
	req.SetPathValue("id", agentID)

	rec := httptest.NewRecorder()
	AgentRotateCertificateHandler(database)(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without auth, got %d", rec.Code)
	}
}

func TestAgentRotateCertificateHandler_NotFound(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	testutil.InjectShared(t, database, false)
	token := testutil.SeedAPIToken(t, database, "admin")
	const agentID = "missing-agent"

	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/"+agentID+"/rotate-certificate", nil)
	req.SetPathValue("id", agentID)
	req.Header.Set("Authorization", "Token "+token)

	rec := httptest.NewRecorder()
	AgentRotateCertificateHandler(database)(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing agent, got %d (body: %s)", rec.Code, rec.Body.String())
	}
}

func TestAgentRotateCertificateHandler_WrongMethod(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	testutil.InjectShared(t, database, false)
	token := testutil.SeedAPIToken(t, database, "admin")
	const agentID = "09B8DF8D-2A1E-11EE-84B4-005056B8D6BE"
	seedAgent(t, database, agentID, 0)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/agents/"+agentID+"/rotate-certificate", nil)
	req.SetPathValue("id", agentID)
	req.Header.Set("Authorization", "Token "+token)

	rec := httptest.NewRecorder()
	AgentRotateCertificateHandler(database)(rec, req)

	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rec.Code)
	}
}
