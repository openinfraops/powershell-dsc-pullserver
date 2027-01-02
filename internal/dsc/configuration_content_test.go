package dsc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/hex"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// testutil.GenDSCClientCert generates a self-signed certificate representing the client
// certificate a DSC node presents during the TLS handshake.
func genDSCClientCert(t *testing.T) *x509.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "https://dsc-console.example.com:8484/PSDSCPullServer.svc"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return cert
}

// TestConfigurationContentHandler_ExtractsAgentIdFromDSCWrapper verifies that the
// handler correctly extracts the AgentId from the real DSC format
// "Nodes(AgentId='...')/Configurations(ConfigurationName='...')/ConfigurationContent".
//
// Before the fix, agentId was the whole wrapper "Nodes(AgentId='...')": the
// certificate binding (verifyNodeCertBinding) and the configuration binding
// (agent_configurations) never matched the node row => 403, even with a
// certificate whose thumbprint exactly matched the one in the DB.
func TestConfigurationContentHandler_ExtractsAgentIdFromDSCWrapper(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	nodeStore := store.NewNodeStore(database, "")
	if _, err := database.Exec(`CREATE TABLE agent_configurations (agent_id TEXT, configuration_name TEXT)`); err != nil {
		t.Fatalf("create agent_configurations: %v", err)
	}
	if _, err := database.Exec(`CREATE TABLE configuration_model (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, original_name TEXT, previous_id INTEGER, upload_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP, uploaded_by TEXT NOT NULL, mof_file BLOB NOT NULL, mof_sha256 TEXT NULL, last_usage TIMESTAMP NULL)`); err != nil {
		t.Fatalf("create configuration_model: %v", err)
	}

	cert := testutil.GenDSCClientCert(t)
	sum := sha1.Sum(cert.Raw)
	thumbprint := strings.ToLower(hex.EncodeToString(sum[:]))

	const (
		agentID    = "09b8df8d-2a1e-11ee-84b4-005056b8d6be"
		configName = "rwappsaigui001"
	)

	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state) VALUES (?, ?, ?, ?)`,
		agentID, "RWAPPSAIGUI001", thumbprint, "pending_apply"); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`, agentID, configName); err != nil {
		t.Fatalf("seed config link: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO configuration_model (name, uploaded_by, mof_file) VALUES (?, ?, ?)`, configName, "tester", []byte("MOF-CONTENT")); err != nil {
		t.Fatalf("seed config model: %v", err)
	}

	// Inject the shared DB and the app config (client cert validation ON).
	oldShared := store.Shared()
	oldAppConfig := config.Current
	defer func() {
		store.SetShared(oldShared)
		config.Current = oldAppConfig
	}()
	store.SetShared(database)
	config.Current = &config.AppConfig{
		DSCPullServer: config.HTTPConfig{EnableClientCertValidation: config.Ptr(true), BypassCAValidation: true},
	}

	req := httptest.NewRequest(http.MethodGet,
		"/PSDSCPullServer.svc/Nodes(AgentId='"+agentID+"')/Configurations(ConfigurationName='"+configName+"')/ConfigurationContent",
		nil)
	// Reproduces the ServeMux routing (Go 1.22+) that splits {node} / {config}.
	req.SetPathValue("node", "Nodes(AgentId='"+agentID+"')")
	req.SetPathValue("config", "Configurations(ConfigurationName='"+configName+"')")
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	rec := httptest.NewRecorder()
	ConfigurationContentHandler(nodeStore, rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	if got := rec.Body.String(); got != "MOF-CONTENT" {
		t.Fatalf("expected MOF body, got %q", got)
	}
}

// --- R16: quarantine and rollout gate must be enforced on ConfigurationContent ---

// seedGatedRingForTest creates the tables that make PullGateDecision see ring 1 as
// a gated ring with no persisted decision (the monitor has not run yet), which the
// pull path treats as blocked (fail closed). The master switch is ON.
func seedGatedRingForTest(t *testing.T, database *sql.DB) {
	t.Helper()
	testutil.MustExec(t, database, `CREATE TABLE dsc_settings (id INTEGER PRIMARY KEY, group_deployment_enabled INTEGER DEFAULT 0)`)
	testutil.MustExec(t, database, `INSERT INTO dsc_settings (id, group_deployment_enabled) VALUES (1, 1)`)
	testutil.MustExec(t, database, `CREATE TABLE deployment_groups (id INTEGER PRIMARY KEY, name TEXT, position INTEGER)`)
	testutil.MustExec(t, database, `INSERT INTO deployment_groups (id, name, position) VALUES (1, 'RingA', 1)`)
	// Empty group_rollout_policy => GetRolloutPolicy returns the default GateEnabled=true.
	testutil.MustExec(t, database, `CREATE TABLE group_rollout_policy (
		group_id INTEGER, gate_enabled INTEGER, promotion_mode TEXT, promotion_percent REAL,
		failure_tolerance_percent REAL, observation_minutes INTEGER, empty_dependency TEXT)`)
	// Empty group_gate => a gated ring with no persisted decision fails closed.
	testutil.MustExec(t, database, `CREATE TABLE group_gate (
		group_id INTEGER, state TEXT, version TEXT, config_revision INTEGER, percent REAL,
		applied_members INTEGER, validated_members INTEGER, total_members INTEGER,
		blocking_group_id INTEGER, blocking_reason TEXT, missing_nodes TEXT,
		forced_version TEXT, forced_by TEXT, forced_reason TEXT, forced_at TEXT,
		frozen_manually INTEGER, updated_at TEXT)`)
	testutil.MustExec(t, database, `CREATE TABLE agent_group_assignments (agent_id TEXT, group_id INTEGER)`)
	testutil.MustExec(t, database, `CREATE TABLE agent_tags (agent_id TEXT, tag_key TEXT, tag_value TEXT)`)
}

func TestConfigurationContent_Quarantined_403(t *testing.T) {
	database := setupDSCIntegrationDB(t)
	nodeStore := store.NewNodeStore(database, "")
	// The membership tables make IsAgentQuarantined resolvable; the node carries no
	// tag, so it is quarantined (R3).
	testutil.SeedMembershipForTagTest(t, database)
	testutil.InjectShared(t, database, true)

	cert := testutil.GenDSCClientCert(t)
	thumb := thumbprintOf(t, cert)
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state) VALUES (?, ?, ?, ?)`,
		dscAgentID, dscNodeName, thumb, "compliant")
	testutil.MustExec(t, database, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`,
		dscAgentID, dscConfigName)
	testutil.MustExec(t, database, `INSERT INTO configuration_model (name, mof_file, uploaded_by) VALUES (?, ?, ?)`,
		dscConfigName, []byte("MOF"), "test")

	req := httptest.NewRequest(http.MethodGet,
		"/PSDSCPullServer.svc/Nodes(AgentId='"+dscAgentID+"')/Configurations(ConfigurationName='"+dscConfigName+"')/ConfigurationContent",
		nil)
	req.SetPathValue("node", "Nodes(AgentId='"+dscAgentID+"')")
	req.SetPathValue("config", "Configurations(ConfigurationName='"+dscConfigName+"')")
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	rec := httptest.NewRecorder()
	ConfigurationContentHandler(nodeStore, rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for a quarantined node, got %d (body: %s)", rec.Code, rec.Body.String())
	}
}

func TestConfigurationContent_Gated_403(t *testing.T) {
	database := setupDSCIntegrationDB(t)
	nodeStore := store.NewNodeStore(database, "")
	seedGatedRingForTest(t, database)
	testutil.InjectShared(t, database, true)

	cert := testutil.GenDSCClientCert(t)
	thumb := thumbprintOf(t, cert)
	// The node is tagged (so not quarantined) and already cached into ring 1
	// (effective_group_id), but ring 1's gate is closed (no persisted decision).
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state, effective_group_id, quarantined) VALUES (?, ?, ?, ?, 1, 0)`,
		dscAgentID, dscNodeName, thumb, "compliant")
	testutil.MustExec(t, database, `INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES (?, ?, ?)`,
		dscAgentID, "environment", "dev")
	testutil.MustExec(t, database, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`,
		dscAgentID, dscConfigName)
	testutil.MustExec(t, database, `INSERT INTO configuration_model (name, mof_file, uploaded_by) VALUES (?, ?, ?)`,
		dscConfigName, []byte("MOF"), "test")

	req := httptest.NewRequest(http.MethodGet,
		"/PSDSCPullServer.svc/Nodes(AgentId='"+dscAgentID+"')/Configurations(ConfigurationName='"+dscConfigName+"')/ConfigurationContent",
		nil)
	req.SetPathValue("node", "Nodes(AgentId='"+dscAgentID+"')")
	req.SetPathValue("config", "Configurations(ConfigurationName='"+dscConfigName+"')")
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	rec := httptest.NewRecorder()
	ConfigurationContentHandler(nodeStore, rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for a gated node, got %d (body: %s)", rec.Code, rec.Body.String())
	}
}
