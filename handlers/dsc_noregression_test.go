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

	"go-dsc-pull/internal/db"
	"go-dsc-pull/internal/global"
	"go-dsc-pull/internal/schema"
	"go-dsc-pull/internal/service"

	_ "modernc.org/sqlite"
)

// setupDSCRegisterDB crée une base SQLite en mémoire DÉDIÉE (connexion unique,
// SetMaxOpenConns(1)) avec toutes les tables nécessaires au flux d'enregistrement
// DSC, y compris celles ré-attachées par migrateTempAgentToRealID
// (agent_tags, agent_ips, node_properties). Avec ":memory:", chaque connexion du
// pool serait une base vide distincte ; forcer une connexion unique garantit que
// les requêtes successives voient le même schéma et les mêmes données.
func setupDSCRegisterDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	database.SetMaxOpenConns(1)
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
			reregistration_window_until TIMESTAMP NULL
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
		DSCPullServer: schema.HTTPConfig{RegistrationKey: dscRegKey, EnableClientCertValidation: true},
		WebUI:         schema.HTTPConfig{TrustedProxies: []string{}},
	}
	t.Cleanup(func() { global.AppConfig = old })
	db.SetShared(database)
	return database
}

// TestRegisterHandler_PreEnrolledTempMigration est la non-régression clé du flux
// d'enrôlement : un nœud pré-inscrit (agent TEMP-*, état waiting_for_registration)
// qui s'enregistre doit être migré vers son identité réelle, sa pré-inscription
// TEMP supprimée, son certificat stocké et sa configuration ré-attachée à l'ID
// réel. Sans la migration, un nœud pré-enrôlé resterait coincé en pré-enrollement.
func TestRegisterHandler_PreEnrolledTempMigration(t *testing.T) {
	database := setupDSCRegisterDB(t)

	const tempAgentID = "TEMP-pre-enroll"
	const realAgentID = "22222222-3333-4444-5555-666666666666"

	// Pré-inscription TEMP : même node_name que le nœud qui va s'enregistrer.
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

	// La pré-inscription TEMP doit avoir été supprimée.
	var tempCount int
	if err := database.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = ?`, tempAgentID).Scan(&tempCount); err != nil {
		t.Fatalf("count temp agent: %v", err)
	}
	if tempCount != 0 {
		t.Fatalf("expected TEMP pre-enrollment row to be removed, got %d", tempCount)
	}

	// L'agent réel doit exister avec l'état d'enrôlement, le node_name et le
	// certificat du nœud.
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

	// La configuration doit être ré-attachée à l'ID réel (et non rester sur TEMP-*).
	var cfgCount int
	if err := database.QueryRow(`SELECT COUNT(*) FROM agent_configurations WHERE agent_id = ? AND configuration_name = ?`, realAgentID, dscRegConfigName).Scan(&cfgCount); err != nil {
		t.Fatalf("query re-attached config: %v", err)
	}
	if cfgCount != 1 {
		t.Fatalf("expected configuration re-attached to real agent, got %d", cfgCount)
	}
}

// TestGetDscAction_NeedsConfigWhenChecksumDiffers est la non-régression de la
// query de configuration : quand le checksum SHA-256 envoyé par le nœud ne
// correspond pas au MOF stocké, GetDscAction doit demander au nœud de tirer la
// configuration (NodeStatus = "GetConfiguration"), pas lui dire qu'il est OK.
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

	// Checksum délibérément erroné (≠ sha256(mof) stocké) : le nœud doit re-puller.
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

// TestGetDscAction_ConfigNotFound est la non-régression de la query de
// configuration quand le MOF est absent de la base : le nœud doit recevoir
// "GetConfiguration" (il n'a rien à appliquer), et non une erreur serveur.
func TestGetDscAction_ConfigNotFound(t *testing.T) {
	database := setupDSCIntegrationDB(t)
	injectShared(t, database, true)

	cert := genDSCClientCert(t)
	thumb := thumbprintOf(t, cert)
	mustExec(t, database, `INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state) VALUES (?, ?, ?, ?)`,
		dscAgentID, dscNodeName, thumb, "compliant")
	mustExec(t, database, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`,
		dscAgentID, dscConfigName)
	// Volontairement AUCUNE ligne configuration_model : le MOF est introuvable.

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

// TestRegisterHandler_CertValidationDisabledNonRegression garantit qu'avec la
// validation du certificat client désactivée, un nouvel enregistrement reste
// accepté (le flux ne dépend pas d'une empreinte déjà connue).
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
