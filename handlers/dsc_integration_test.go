package handlers

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/service"
)

const (
	// Registration key used by the registration tests (DSC signature).
	dscRegKey = "dsc-registration-test-key-0123456789abcdef"
	// Signed x-ms-date for the registration request.
	dscRegXmsDate = "2026-11-26T00:00:00Z"
	// Node identity used by the registration test.
	dscRegAgentID    = "11111111-2222-3333-4444-555555555555"
	dscRegNodeName   = "REGISTER-NODE"
	dscRegConfigName = "webconfig"

	// Node identity used by the GetDscAction / ConfigurationContent tests.
	// Distinct from the registration identity so the in-progress compilation key
	// (service.activeCompiles) is never shared between two tests.
	dscAgentID    = "66666666-7777-8888-9999-000000000000"
	dscNodeName   = "PULL-NODE"
	dscConfigName = "webconfig"

	// Module used by the module download test.
	dscModuleName    = "xWebSite"
	dscModuleVersion = "2.6.0.0"
)

// setupDSCIntegrationDB creates an in-memory SQLite DB with all tables needed by
// the DSC handlers: agents (via setupAgentsDB), agent_configurations,
// configuration_model and modules.
func setupDSCIntegrationDB(t *testing.T) *sql.DB {
	t.Helper()
	database := setupAgentsDB(t)

	mustExec(t, database, `CREATE TABLE agent_configurations (
		agent_id TEXT,
		configuration_name TEXT,
		PRIMARY KEY (agent_id, configuration_name)
	)`)

	mustExec(t, database, `CREATE TABLE configuration_model (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		original_name TEXT,
		previous_id INTEGER,
		upload_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		uploaded_by TEXT NOT NULL,
		mof_file BLOB NOT NULL,
		last_usage TIMESTAMP
	)`)

	mustExec(t, database, `CREATE TABLE modules (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		version TEXT NOT NULL,
		checksum TEXT NOT NULL,
		zip_blob BLOB NOT NULL,
		uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
	)`)

	return database
}

// injectDSCShared completes injectShared with the fields required by the
// registration handler: the SQL driver (to pick the SQLite INSERT branch) and the
// registration key. The cleanup (restoring db.Shared and global.AppConfig) is
// handled by injectShared in t.Cleanup.
func injectDSCShared(t *testing.T, database *sql.DB, driver, registrationKey string, enableCertValidation bool) {
	t.Helper()
	injectShared(t, database, enableCertValidation)
	global.AppConfig.Database.Driver = driver
	global.AppConfig.DSCPullServer.RegistrationKey = registrationKey
}

// thumbprintOf computes the SHA-1 thumbprint (lowercase hex) of a client cert,
// exactly as clientCertThumbprint computes it on the handler side.
func thumbprintOf(t *testing.T, cert *x509.Certificate) string {
	t.Helper()
	raw := sha1.Sum(cert.Raw)
	return strings.ToLower(hex.EncodeToString(raw[:]))
}

// dscRegAuth builds the DSC signature Authorization header ("Shared <sig>") for a
// given body and date, per ValidateDSCRegistrationKey: base64(sha256(body)) +
// "\n" + xmsDate, then HMAC-SHA256 with the registration key.
func dscRegAuth(body []byte, xmsDate, registrationKey string) string {
	key := []byte(registrationKey)
	bodyHash := sha256.Sum256(body)
	bodyHashB64 := base64.StdEncoding.EncodeToString(bodyHash[:])
	stringToSign := bodyHashB64 + "\n" + xmsDate
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(stringToSign))
	return "Shared " + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// dscRegisterRequest builds the typical DSC registration request (PUT) by
// correctly signing the given body.
func dscRegisterRequest(t *testing.T, body []byte, reqAgentID string, cert *x509.Certificate) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodPut,
		"/PSDSCPullServer.svc/Nodes(AgentId='"+reqAgentID+"')",
		strings.NewReader(string(body)))
	req.SetPathValue("node", "Nodes(AgentId='"+reqAgentID+"')")
	req.Header.Set("x-ms-date", dscRegXmsDate)
	req.Header.Set("Authorization", dscRegAuth(body, dscRegXmsDate, dscRegKey))
	if cert != nil {
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	}
	return req
}

// TestRegisterHandler_Success verifies the nominal registration flow:
// valid signature => 200, agent inserted with state='pending_apply', and the
// configuration linked to the node.
func TestRegisterHandler_Success(t *testing.T) {
	database := setupDSCIntegrationDB(t)
	injectDSCShared(t, database, "sqlite", dscRegKey, true)

	cert := genDSCClientCert(t)
	thumb := thumbprintOf(t, cert)
	body := []byte(fmt.Sprintf(`{"AgentInformation":{"NodeName":%q,"LCMVersion":"1.0"},"RegistrationInformation":{"RegistrationMessageType":"Initial","CertificateInformation":{"Thumbprint":%q}},"ConfigurationNames":[%q]}`,
		dscRegNodeName, thumb, dscRegConfigName))

	rec := httptest.NewRecorder()
	RegisterHandler(rec, dscRegisterRequest(t, body, dscRegAgentID, cert))

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	var resp schema.RegisterResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode register response: %v", err)
	}
	if resp.AgentId != dscRegAgentID {
		t.Fatalf("expected AgentId %q, got %q", dscRegAgentID, resp.AgentId)
	}

	var nodeName, state string
	if err := database.QueryRow(`SELECT node_name, state FROM agents WHERE agent_id = ?`, dscRegAgentID).Scan(&nodeName, &state); err != nil {
		t.Fatalf("query registered agent: %v", err)
	}
	if nodeName != dscRegNodeName {
		t.Fatalf("expected node_name %q, got %q", dscRegNodeName, nodeName)
	}
	if state != "pending_apply" {
		t.Fatalf("expected state 'pending_apply', got %q", state)
	}

	var cfgCount int
	if err := database.QueryRow(`SELECT COUNT(*) FROM agent_configurations WHERE agent_id = ? AND configuration_name = ?`, dscRegAgentID, dscRegConfigName).Scan(&cfgCount); err != nil {
		t.Fatalf("query linked configuration: %v", err)
	}
	if cfgCount != 1 {
		t.Fatalf("expected 1 linked configuration, got %d", cfgCount)
	}

	// Registration triggers an asynchronous compile (no-op without a config
	// repository). Wait for it to finish so it does not read db.Shared() after the
	// test's cleanup (shared DB restore).
	service.WaitForNodeCompile(dscRegNodeName, 2*time.Second)
}

// TestRegisterHandler_BadSignature verifies that an invalid DSC signature is
// rejected with 401.
func TestRegisterHandler_BadSignature(t *testing.T) {
	database := setupDSCIntegrationDB(t)
	injectDSCShared(t, database, "sqlite", dscRegKey, true)

	body := []byte(`{"AgentInformation":{"NodeName":"NODE-BAD"}}`)
	req := dscRegisterRequest(t, body, dscRegAgentID, nil)
	// Corrupt the signature: replace the header with a wrong signature.
	req.Header.Set("Authorization", "Shared c29tZS1iYWQtc2lnbmF0dXJl")

	rec := httptest.NewRecorder()
	RegisterHandler(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d (body: %s)", rec.Code, rec.Body.String())
	}
}

// TestGetDscAction_Success_OK verifies that GetDscAction returns NodeStatus=OK
// when the thumbprint sent by the node matches the stored MOF.
func TestGetDscAction_Success_OK(t *testing.T) {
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

	checksum := sha256SumHex(mof)
	body := fmt.Sprintf(`{"ClientStatus":[{"ConfigurationName":%q,"Checksum":%q,"ChecksumAlgorithm":"SHA-256"}]}`,
		dscConfigName, checksum)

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
	if resp.NodeStatus != "OK" {
		t.Fatalf("expected NodeStatus OK, got %q", resp.NodeStatus)
	}
	if len(resp.Details) != 1 {
		t.Fatalf("expected 1 detail, got %d", len(resp.Details))
	}
	if resp.Details[0].ConfigurationName != dscConfigName || resp.Details[0].Status != "OK" {
		t.Fatalf("unexpected detail: %+v", resp.Details[0])
	}
}

// TestGetDscAction_LogInjectionNeutralized is the regression test for the
// log-line injection finding: the request-body ConfigurationName and Checksum
// were written to the standard logger with %s, so a JSON-encoded newline became
// a real physical line break. The handler now passes both through
// logs.SanitizeLogMessage before logging. A matching configuration_model row is
// created so the hash-reporting branch (which logs both fields) is reached.
func TestGetDscAction_LogInjectionNeutralized(t *testing.T) {
	database := setupDSCIntegrationDB(t)
	injectShared(t, database, false) // client-certificate validation disabled

	// A registered node must exist for the lifecycle / not-deleted checks.
	mustExec(t, database, `INSERT INTO agents (agent_id, node_name, state) VALUES (?, ?, ?)`,
		dscAgentID, dscNodeName, "compliant")
	mustExec(t, database, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`,
		dscAgentID, dscConfigName)

	// Attacker-controlled ConfigurationName / Checksum carrying embedded CR/LF.
	const injectedConfigName = "cfg\nFAKE"
	const injectedChecksum = "sum\nFAKE"
	if !strings.Contains(injectedConfigName, "\n") || !strings.Contains(injectedChecksum, "\n") {
		t.Fatal("test setup: injected values must contain a newline")
	}
	mof := []byte("instance of MSFT_RoleResource as $ref { ResourceID = \"[xWebSite]demo\"; };")
	mustExec(t, database, `INSERT INTO configuration_model (name, mof_file, uploaded_by) VALUES (?, ?, ?)`,
		injectedConfigName, mof, "test")

	body := fmt.Sprintf(`{"ClientStatus":[{"ConfigurationName":%q,"Checksum":%q,"ChecksumAlgorithm":"SHA-256"}]}`,
		injectedConfigName, injectedChecksum)

	var buf bytes.Buffer
	oldOut := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(oldOut)

	req := httptest.NewRequest(http.MethodPost,
		"/PSDSCPullServer.svc/Nodes(AgentId='"+dscAgentID+"')/GetDscAction",
		strings.NewReader(body))
	req.SetPathValue("node", "Nodes(AgentId='"+dscAgentID+"')")

	rec := httptest.NewRecorder()
	GetDscActionNodeHandlerWithId(rec, req, dscAgentID)

	// The injected newline must never be reproduced verbatim: SanitizeLogMessage
	// turns it into a space, so "FAKE" stays on the same physical line.
	out := buf.String()
	if strings.Contains(out, "\nFAKE") {
		t.Fatalf("log-line injection: attacker-controlled newline was reproduced verbatim:\n%s", out)
	}
}

// TestGetDscAction_PreservesReportFailure verifies that a successful GetAction
// does not overwrite the report-derived state: a node whose last DSC report was
// a Failure must keep state='Failure' on the Nodes page (the badge reflects the
// report outcome), even though GetAction confirms its config checksum matches.
func TestGetDscAction_PreservesReportFailure(t *testing.T) {
	database := setupDSCIntegrationDB(t)
	injectShared(t, database, true)

	cert := genDSCClientCert(t)
	thumb := thumbprintOf(t, cert)
	// The node last applied a failing report -> state='Failure'.
	mustExec(t, database, `INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state, has_error_last_report) VALUES (?, ?, ?, ?, ?)`,
		dscAgentID, dscNodeName, thumb, "Failure", 1)
	mustExec(t, database, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`,
		dscAgentID, dscConfigName)

	mof := []byte("instance of MSFT_RoleResource as $ref { ResourceID = \"[xWebSite]demo\"; };")
	mustExec(t, database, `INSERT INTO configuration_model (name, mof_file, uploaded_by) VALUES (?, ?, ?)`,
		dscConfigName, mof, "test")

	checksum := sha256SumHex(mof)
	body := fmt.Sprintf(`{"ClientStatus":[{"ConfigurationName":%q,"Checksum":%q,"ChecksumAlgorithm":"SHA-256"}]}`,
		dscConfigName, checksum)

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
	if resp.NodeStatus != "OK" {
		t.Fatalf("expected NodeStatus OK, got %q", resp.NodeStatus)
	}
	// The report-derived Failure must be preserved, not clobbered to OK.
	var state string
	var hasErr int
	if err := database.QueryRow(`SELECT state, has_error_last_report FROM agents WHERE agent_id = ?`, dscAgentID).Scan(&state, &hasErr); err != nil {
		t.Fatalf("read agent state: %v", err)
	}
	if state != "Failure" {
		t.Fatalf("expected state preserved as Failure, got %q", state)
	}
	if hasErr != 1 {
		t.Fatalf("expected has_error_last_report=1, got %d", hasErr)
	}
}

// TestGetDscAction_403_CertMismatch verifies that a client cert that does not
// match the node's registered thumbprint is refused with 403.
func TestGetDscAction_403_CertMismatch(t *testing.T) {
	database := setupDSCIntegrationDB(t)
	injectShared(t, database, true)

	cert := genDSCClientCert(t)
	// Register a thumbprint DIFFERENT from the presented cert's.
	mustExec(t, database, `INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state) VALUES (?, ?, ?, ?)`,
		dscAgentID, dscNodeName, "aabbccddeeff00112233445566778899aabbccdd", "compliant")
	mustExec(t, database, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`,
		dscAgentID, dscConfigName)

	req := httptest.NewRequest(http.MethodPost,
		"/PSDSCPullServer.svc/Nodes(AgentId='"+dscAgentID+"')/GetDscAction",
		strings.NewReader(`{"ClientStatus":[]}`))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	rec := httptest.NewRecorder()
	GetDscActionNodeHandlerWithId(rec, req, dscAgentID)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d (body: %s)", rec.Code, rec.Body.String())
	}
}

// TestConfigurationContent_Success verifies that ConfigurationContent serves the
// MOF and returns the expected SHA-256 Checksum header.
func TestConfigurationContent_Success(t *testing.T) {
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

	req := httptest.NewRequest(http.MethodGet,
		"/PSDSCPullServer.svc/Nodes(AgentId='"+dscAgentID+"')/Configurations(ConfigurationName='"+dscConfigName+"')/ConfigurationContent",
		nil)
	req.SetPathValue("node", "Nodes(AgentId='"+dscAgentID+"')")
	req.SetPathValue("config", "Configurations(ConfigurationName='"+dscConfigName+"')")
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	rec := httptest.NewRecorder()
	ConfigurationContentHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	if got := rec.Body.String(); got != string(mof) {
		t.Fatalf("expected MOF %q, got %q", string(mof), got)
	}
	expectedChecksum := strings.ToUpper(hex.EncodeToString(func() []byte { h := sha256.Sum256(mof); return h[:] }()))
	if got := rec.Header().Get("Checksum"); got != expectedChecksum {
		t.Fatalf("expected Checksum %q, got %q", expectedChecksum, got)
	}
	if got := rec.Header().Get("ChecksumAlgorithm"); got != "SHA-256" {
		t.Fatalf("expected ChecksumAlgorithm SHA-256, got %q", got)
	}
}

// TestConfigurationContent_403_CertMismatch verifies that a client cert that does
// not match the node is refused with 403.
func TestConfigurationContent_403_CertMismatch(t *testing.T) {
	database := setupDSCIntegrationDB(t)
	injectShared(t, database, true)

	cert := genDSCClientCert(t)
	mustExec(t, database, `INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state) VALUES (?, ?, ?, ?)`,
		dscAgentID, dscNodeName, "aabbccddeeff00112233445566778899aabbccdd", "compliant")
	mustExec(t, database, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`,
		dscAgentID, dscConfigName)

	req := httptest.NewRequest(http.MethodGet,
		"/PSDSCPullServer.svc/Nodes(AgentId='"+dscAgentID+"')/Configurations(ConfigurationName='"+dscConfigName+"')/ConfigurationContent",
		nil)
	req.SetPathValue("node", "Nodes(AgentId='"+dscAgentID+"')")
	req.SetPathValue("config", "Configurations(ConfigurationName='"+dscConfigName+"')")
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	rec := httptest.NewRecorder()
	ConfigurationContentHandler(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d (body: %s)", rec.Code, rec.Body.String())
	}
}

// TestConfigurationContent_403_UnknownAgent verifies that an agentId unknown in
// the DB (or orphaned) is refused with 403: the identity binding fails because
// the node does not exist.
func TestConfigurationContent_403_UnknownAgent(t *testing.T) {
	database := setupDSCIntegrationDB(t)
	injectShared(t, database, true)

	cert := genDSCClientCert(t)
	// No agents row for dscAgentID: verifyNodeCertBinding finds no registered
	// thumbprint => refusal.
	req := httptest.NewRequest(http.MethodGet,
		"/PSDSCPullServer.svc/Nodes(AgentId='"+dscAgentID+"')/Configurations(ConfigurationName='"+dscConfigName+"')/ConfigurationContent",
		nil)
	req.SetPathValue("node", "Nodes(AgentId='"+dscAgentID+"')")
	req.SetPathValue("config", "Configurations(ConfigurationName='"+dscConfigName+"')")
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	rec := httptest.NewRecorder()
	ConfigurationContentHandler(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d (body: %s)", rec.Code, rec.Body.String())
	}
}

// TestConfigurationContent_404_ConfigNotBound verifies that a configuration not
// bound to the node is not served.
//
// NB: issue #82 describes this case as "403", but the ConfigurationContent
// handler returns **404** ("Configuration not found") here — the configuration
// binding happens AFTER the identity (certificate) binding and returns 404, not
// 403. This test documents the actual behavior.
func TestConfigurationContent_404_ConfigNotBound(t *testing.T) {
	database := setupDSCIntegrationDB(t)
	injectShared(t, database, true)

	cert := genDSCClientCert(t)
	thumb := thumbprintOf(t, cert)
	mustExec(t, database, `INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state) VALUES (?, ?, ?, ?)`,
		dscAgentID, dscNodeName, thumb, "compliant")
	// No agent_configurations row: the configuration is not bound to the node.

	req := httptest.NewRequest(http.MethodGet,
		"/PSDSCPullServer.svc/Nodes(AgentId='"+dscAgentID+"')/Configurations(ConfigurationName='"+dscConfigName+"')/ConfigurationContent",
		nil)
	req.SetPathValue("node", "Nodes(AgentId='"+dscAgentID+"')")
	req.SetPathValue("config", "Configurations(ConfigurationName='"+dscConfigName+"')")
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	rec := httptest.NewRecorder()
	ConfigurationContentHandler(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d (body: %s)", rec.Code, rec.Body.String())
	}
}

// TestModuleDownload_Success verifies that ModuleDownload serves the module zip
// when name, version and checksum match.
func TestModuleDownload_Success(t *testing.T) {
	database := setupDSCIntegrationDB(t)

	zip := []byte("PK\x03\x04fake-dsc-module-zip-content")
	checksum := base64.StdEncoding.EncodeToString(zip)
	mustExec(t, database, `INSERT INTO modules (name, version, checksum, zip_blob) VALUES (?, ?, ?, ?)`,
		dscModuleName, dscModuleVersion, checksum, zip)

	req := httptest.NewRequest(http.MethodGet,
		"/PSDSCPullServer.svc/Modules(ModuleName='"+dscModuleName+"')/ModuleContent?ModuleName="+dscModuleName+"&ModuleVersion="+dscModuleVersion+"&Checksum="+checksum,
		nil)
	rec := httptest.NewRecorder()
	ModuleDownloadHandler(database)(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	if got := rec.Body.String(); got != string(zip) {
		t.Fatalf("expected module zip %q, got %q", string(zip), got)
	}
	if got := rec.Header().Get("Checksum"); got != checksum {
		t.Fatalf("expected Checksum %q, got %q", checksum, got)
	}
}

// TestModuleDownload_404_NotFound verifies that ModuleDownload returns 404 for an
// unknown module.
func TestModuleDownload_404_NotFound(t *testing.T) {
	database := setupDSCIntegrationDB(t)

	req := httptest.NewRequest(http.MethodGet,
		"/PSDSCPullServer.svc/Modules(ModuleName='nope')/ModuleContent?ModuleName=nope&ModuleVersion=9.9.9",
		nil)
	rec := httptest.NewRecorder()
	ModuleDownloadHandler(database)(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d (body: %s)", rec.Code, rec.Body.String())
	}
}

// TestModuleDownload_400_ChecksumMismatch verifies that ModuleDownload returns 400
// when the requested checksum does not match the module's.
func TestModuleDownload_400_ChecksumMismatch(t *testing.T) {
	database := setupDSCIntegrationDB(t)

	zip := []byte("PK\x03\x04fake-dsc-module-zip-content")
	checksum := base64.StdEncoding.EncodeToString(zip)
	mustExec(t, database, `INSERT INTO modules (name, version, checksum, zip_blob) VALUES (?, ?, ?, ?)`,
		dscModuleName, dscModuleVersion, checksum, zip)

	req := httptest.NewRequest(http.MethodGet,
		"/PSDSCPullServer.svc/Modules(ModuleName='"+dscModuleName+"')/ModuleContent?ModuleName="+dscModuleName+"&ModuleVersion="+dscModuleVersion+"&Checksum=bG90cy1vZi13cm9uZy1jaGVja3N1bQ==",
		nil)
	rec := httptest.NewRecorder()
	ModuleDownloadHandler(database)(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d (body: %s)", rec.Code, rec.Body.String())
	}
}

// TestModuleDownload_400_MissingFields verifies that ModuleDownload returns 400
// when ModuleName or ModuleVersion is missing.
func TestModuleDownload_400_MissingFields(t *testing.T) {
	database := setupDSCIntegrationDB(t)

	req := httptest.NewRequest(http.MethodGet,
		"/PSDSCPullServer.svc/Modules(ModuleName='x')/ModuleContent?ModuleName="+dscModuleName,
		nil)
	rec := httptest.NewRecorder()
	ModuleDownloadHandler(database)(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d (body: %s)", rec.Code, rec.Body.String())
	}
}

// TestRegisterHandler_NoConfigLink_WhenAgentNotCreated verifies that when agent
// creation fails (upsert errors), the handler does NOT create a configuration
// link (agent_configurations). Without this guard, the INSERT referenced a
// nonexistent agent_id and violated the FOREIGN KEY in MSSQL production
// ("Failed to assign node configuration", FK__agent_con__agent__0B91BA14).
func TestRegisterHandler_NoConfigLink_WhenAgentNotCreated(t *testing.T) {
	database := setupAgentsDB(t)
	// Re-create the agents table with a NOT NULL column without a default that
	// upsertAgent does not provide: the agent INSERT fails, simulating an agent
	// creation failure (as seen in production). Also re-attach agent_configurations
	// (without FK, to observe the guard's behavior independently of the constraint).
	mustExec(t, database, `DROP TABLE agents`)
	mustExec(t, database, `CREATE TABLE agents (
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
		must_fail TEXT NOT NULL
	)`)
	mustExec(t, database, `CREATE TABLE agent_configurations (
		agent_id TEXT,
		configuration_name TEXT,
		PRIMARY KEY (agent_id, configuration_name)
	)`)
	injectDSCShared(t, database, "sqlite", dscRegKey, true)

	cert := genDSCClientCert(t)
	thumb := thumbprintOf(t, cert)
	// No ConfigurationNames: the "new node without config" path that tried to assign
	// the default config (node_name).
	body := []byte(fmt.Sprintf(`{"AgentInformation":{"NodeName":%q,"LCMVersion":"1.0"},"RegistrationInformation":{"RegistrationMessageType":"Initial","CertificateInformation":{"Thumbprint":%q}}}`,
		dscRegNodeName, thumb))

	rec := httptest.NewRecorder()
	RegisterHandler(rec, dscRegisterRequest(t, body, dscRegAgentID, cert))

	// The handler returns 200 even if the upsert fails (the error is only logged).
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	var cfgCount int
	if err := database.QueryRow(`SELECT COUNT(*) FROM agent_configurations WHERE agent_id = ?`, dscRegAgentID).Scan(&cfgCount); err != nil {
		t.Fatalf("query agent_configurations: %v", err)
	}
	if cfgCount != 0 {
		t.Fatalf("expected 0 linked configurations for an uncreated agent, got %d", cfgCount)
	}
}
