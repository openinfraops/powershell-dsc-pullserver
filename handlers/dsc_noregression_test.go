package handlers

import (
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/service"

	_ "modernc.org/sqlite"
)

// setupDSCRegisterDB creates an in-memory SQLite DB in shared cache
// (cache=shared) with all tables needed by the DSC registration flow, including
// those re-attached by migrateTempAgentToRealID (agent_tags, agent_ips,
// node_properties). The shared cache guarantees that all pool connections see the
// same schema and data.
func setupDSCRegisterDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", uniqueMemoryDSN(t))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() {
		database.Close()
		db.SetShared(nil)
	})

	for _, stmt := range []string{
		`CREATE TABLE agents (
			agent_id TEXT PRIMARY KEY,
			node_name TEXT,
			lcm_version TEXT,
			registration_type TEXT,
			certificate_thumbprint TEXT,
			certificate_subject TEXT,
			certificate_issuer TEXT,
			certificate_notbefore TEXT,
			certificate_notafter TEXT,
			certificate_public_key TEXT,
			certificate_key_algorithm TEXT,
			registered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			last_communication TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			has_error_last_report BOOLEAN DEFAULT 0,
			needs_recompile INTEGER DEFAULT 0,
			force_cert_rotation INTEGER DEFAULT 0,
			deleted_at TIMESTAMP NULL,
			deleted_by TEXT NULL,
			state TEXT,
			reboot_pending INTEGER DEFAULT 0,
			reboot_pending_since TIMESTAMP NULL,
			reboot_requested_by TEXT NULL,
			reboot_loop INTEGER DEFAULT 0,
			reboot_request_count INTEGER DEFAULT 0,
			persistent INTEGER DEFAULT 0,
			reregistration_window_until TIMESTAMP NULL,
			maintenance INTEGER DEFAULT 0,
			maintenance_reason TEXT NULL,
			maintenance_since TIMESTAMP NULL,
			effective_group_id INTEGER NULL,
			quarantined INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE TABLE agent_configurations (
			agent_id TEXT,
			configuration_name TEXT,
			PRIMARY KEY (agent_id, configuration_name)
		)`,
		`CREATE TABLE configuration_model (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			original_name TEXT,
			previous_id INTEGER,
			upload_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			uploaded_by TEXT NOT NULL,
			mof_file BLOB NOT NULL,
			last_usage TIMESTAMP
		)`,
		`CREATE TABLE agent_tags (agent_id TEXT)`,
		`CREATE TABLE agent_ips (agent_id TEXT)`,
		`CREATE TABLE node_properties (node_id TEXT)`,
	} {
		if _, err := database.Exec(stmt); err != nil {
			t.Fatalf("create table: %v", err)
		}
	}

	old := global.AppConfig
	global.AppConfig = &schema.AppConfig{
		Database:      schema.DBConfig{Driver: "sqlite"},
		DSCPullServer: schema.HTTPConfig{RegistrationKey: dscRegKey, EnableClientCertValidation: schema.Ptr(true)},
		WebUI:         schema.HTTPConfig{TrustedProxies: []string{}},
	}
	t.Cleanup(func() { global.AppConfig = old })
	db.SetShared(database)
	return database
}

// TestRegisterHandler_PreEnrolledTempMigration is the key non-regression of the
// enrollment flow: a pre-enrolled node (agent TEMP-*, state waiting_for_registration)
// that registers must be migrated to its real identity, its TEMP pre-enrollment
// removed, its certificate stored and its configuration re-attached to the real
// ID. Without the migration, a pre-enrolled node would stay stuck in pre-enrollment.
func TestRegisterHandler_PreEnrolledTempMigration(t *testing.T) {
	database := setupDSCRegisterDB(t)

	const tempAgentID = "TEMP-pre-enroll"
	const realAgentID = "22222222-3333-4444-5555-666666666666"

	// TEMP pre-enrollment: same node_name as the node that is about to register.
	mustExec(t, database, `INSERT INTO agents (agent_id, node_name, state) VALUES (?, ?, ?)`,
		tempAgentID, dscRegNodeName, "waiting_for_registration")
	mustExec(t, database, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`,
		tempAgentID, dscRegConfigName)

	cert := genDSCClientCert(t)
	thumb := thumbprintOf(t, cert)
	body := []byte(fmt.Sprintf(`{"AgentInformation":{"NodeName":%q,"LCMVersion":"1.0"},"RegistrationInformation":{"RegistrationMessageType":"Initial","CertificateInformation":{"Thumbprint":%q}},"ConfigurationNames":[%q]}`,
		dscRegNodeName, thumb, dscRegConfigName))

	rec := httptest.NewRecorder()
	RegisterHandler(rec, dscRegisterRequest(t, body, realAgentID, cert))

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	// The TEMP pre-enrollment must have been removed.
	var tempCount int
	if err := database.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = ?`, tempAgentID).Scan(&tempCount); err != nil {
		t.Fatalf("count temp agent: %v", err)
	}
	if tempCount != 0 {
		t.Fatalf("expected TEMP pre-enrollment row to be removed, got %d", tempCount)
	}

	// The real agent must exist with the enrollment state, the node_name and the
	// node's certificate.
	var state, nodeName, storedThumb string
	if err := database.QueryRow(`SELECT state, node_name, certificate_thumbprint FROM agents WHERE agent_id = ?`, realAgentID).Scan(&state, &nodeName, &storedThumb); err != nil {
		t.Fatalf("query real agent: %v", err)
	}
	if state != "pending_apply" {
		t.Fatalf("expected state 'pending_apply', got %q", state)
	}
	if nodeName != dscRegNodeName {
		t.Fatalf("expected node_name %q, got %q", dscRegNodeName, nodeName)
	}
	if storedThumb != thumb {
		t.Fatalf("expected thumbprint %q, got %q", thumb, storedThumb)
	}

	// The configuration must be re-attached to the real ID (and not stay on TEMP-*).
	var cfgCount int
	if err := database.QueryRow(`SELECT COUNT(*) FROM agent_configurations WHERE agent_id = ? AND configuration_name = ?`, realAgentID, dscRegConfigName).Scan(&cfgCount); err != nil {
		t.Fatalf("query re-attached config: %v", err)
	}
	if cfgCount != 1 {
		t.Fatalf("expected configuration re-attached to real agent, got %d", cfgCount)
	}
}

// TestGetDscAction_NeedsConfigWhenChecksumDiffers is the non-regression of the
// configuration query: when the SHA-256 checksum sent by the node does not match
// the stored MOF, GetDscAction must tell the node to pull the configuration
// (NodeStatus = "GetConfiguration"), not that it is OK.
func TestGetDscAction_NeedsConfigWhenChecksumDiffers(t *testing.T) {
	database := setupDSCIntegrationDB(t)
	injectShared(t, database, true)

	cert := genDSCClientCert(t)
	thumb := thumbprintOf(t, cert)
	mustExec(t, database, `INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state) VALUES (?, ?, ?, ?)`,
		dscAgentID, dscNodeName, thumb, "compliant")
	mustExec(t, database, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`,
		dscAgentID, dscConfigName)

	mof := []byte("instance of MSFT_RoleResource as $ref { ResourceID = \"[xWebSite]demo\"; };")
	mustExec(t, database, `INSERT INTO configuration_model (name, mof_file, uploaded_by) VALUES (?, ?, ?)`,
		dscConfigName, mof, "test")

	// Deliberately wrong checksum (≠ stored sha256(mof)): the node must re-pull.
	body := fmt.Sprintf(`{"ClientStatus":[{"ConfigurationName":%q,"Checksum":%q,"ChecksumAlgorithm":"SHA-256"}]}`,
		dscConfigName, "WRONGCHECKSUM0000000000")
	req := httptest.NewRequest(http.MethodPost,
		"/PSDSCPullServer.svc/Nodes(AgentId='"+dscAgentID+"')/GetDscAction",
		strings.NewReader(body))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	rec := httptest.NewRecorder()
	GetDscActionNodeHandlerWithId(rec, req, dscAgentID)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	var resp schema.DscActionResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode GetDscAction response: %v", err)
	}
	if resp.NodeStatus != "GetConfiguration" {
		t.Fatalf("expected NodeStatus 'GetConfiguration', got %q", resp.NodeStatus)
	}
	if len(resp.Details) != 1 || resp.Details[0].Status != "GetConfiguration" {
		t.Fatalf("expected detail status 'GetConfiguration', got %+v", resp.Details)
	}
}

// TestGetDscAction_ConfigNotFound is the non-regression of the configuration
// query when the MOF is absent from the DB: the node must receive
// "GetConfiguration" (it has nothing to apply), and not a server error.
func TestGetDscAction_ConfigNotFound(t *testing.T) {
	database := setupDSCIntegrationDB(t)
	injectShared(t, database, true)

	cert := genDSCClientCert(t)
	thumb := thumbprintOf(t, cert)
	mustExec(t, database, `INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state) VALUES (?, ?, ?, ?)`,
		dscAgentID, dscNodeName, thumb, "compliant")
	mustExec(t, database, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`,
		dscAgentID, dscConfigName)
	// Deliberately NO configuration_model row: the MOF cannot be found.

	body := fmt.Sprintf(`{"ClientStatus":[{"ConfigurationName":%q,"Checksum":%q,"ChecksumAlgorithm":"SHA-256"}]}`,
		dscConfigName, "DEADBEEF000000000000000000000000")
	req := httptest.NewRequest(http.MethodPost,
		"/PSDSCPullServer.svc/Nodes(AgentId='"+dscAgentID+"')/GetDscAction",
		strings.NewReader(body))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	rec := httptest.NewRecorder()
	GetDscActionNodeHandlerWithId(rec, req, dscAgentID)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	var resp schema.DscActionResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode GetDscAction response: %v", err)
	}
	if resp.NodeStatus != "GetConfiguration" {
		t.Fatalf("expected NodeStatus 'GetConfiguration', got %q", resp.NodeStatus)
	}
}

// TestRegisterHandler_CertValidationDisabledNonRegression guarantees that, with
// client cert validation disabled, a new registration is still accepted (the flow
// does not depend on an already-known thumbprint).
func TestRegisterHandler_CertValidationDisabledNonRegression(t *testing.T) {
	database := setupDSCIntegrationDB(t)
	injectDSCShared(t, database, "sqlite", dscRegKey, false)

	cert := genDSCClientCert(t)
	thumb := thumbprintOf(t, cert)
	body := []byte(fmt.Sprintf(`{"AgentInformation":{"NodeName":%q,"LCMVersion":"1.0"},"RegistrationInformation":{"RegistrationMessageType":"Initial","CertificateInformation":{"Thumbprint":%q}},"ConfigurationNames":[%q]}`,
		dscRegNodeName, thumb, dscRegConfigName))

	rec := httptest.NewRecorder()
	RegisterHandler(rec, dscRegisterRequest(t, body, dscRegAgentID, cert))

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	var state string
	if err := database.QueryRow(`SELECT state FROM agents WHERE agent_id = ?`, dscRegAgentID).Scan(&state); err != nil {
		t.Fatalf("query registered agent: %v", err)
	}
	if state != "pending_apply" {
		t.Fatalf("expected state 'pending_apply', got %q", state)
	}
	service.WaitForNodeCompile(dscRegNodeName, 2*time.Second)
}
