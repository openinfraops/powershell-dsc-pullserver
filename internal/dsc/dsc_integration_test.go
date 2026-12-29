package dsc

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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/platform/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/testutil"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/service"
	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"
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
// the DSC handlers: agents (via testutil.SetupAgentsDB), agent_configurations,
// configuration_model and modules.
func setupDSCIntegrationDB(t *testing.T) *sql.DB {
	t.Helper()
	database := testutil.SetupAgentsDB(t)

	testutil.MustExec(t, database, `CREATE TABLE agent_configurations (
		agent_id TEXT,
		configuration_name TEXT,
		PRIMARY KEY (agent_id, configuration_name)
	)`)

	testutil.MustExec(t, database, `CREATE TABLE configuration_model (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		original_name TEXT,
		previous_id INTEGER,
		upload_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		uploaded_by TEXT NOT NULL,
		mof_file BLOB NOT NULL,
		mof_sha256 TEXT NULL,
		last_usage TIMESTAMP
	)`)

	testutil.MustExec(t, database, `CREATE TABLE modules (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		version TEXT NOT NULL,
		checksum TEXT NOT NULL,
		zip_blob BLOB NOT NULL,
		uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
	)`)

	return database
}

// injectDSCShared completes testutil.InjectShared with the fields required by the
// registration handler: the SQL driver (to pick the SQLite INSERT branch) and the
// registration key. The cleanup (restoring db.Shared and config.Current) is
// handled by testutil.InjectShared in t.Cleanup.
func injectDSCShared(t *testing.T, database *sql.DB, driver, registrationKey string, enableCertValidation bool) {
	t.Helper()
	testutil.InjectShared(t, database, enableCertValidation)
	config.Current.Database.Driver = driver
	config.Current.DSCPullServer.RegistrationKey = registrationKey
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

	cert := testutil.GenDSCClientCert(t)
	thumb := thumbprintOf(t, cert)
	body := []byte(fmt.Sprintf(`{"AgentInformation":{"NodeName":%q,"LCMVersion":"1.0"},"RegistrationInformation":{"RegistrationMessageType":"Initial","CertificateInformation":{"Thumbprint":%q}},"ConfigurationNames":[%q]}`,
		dscRegNodeName, thumb, dscRegConfigName))

	rec := httptest.NewRecorder()
	RegisterHandler(database)(rec, dscRegisterRequest(t, body, dscRegAgentID, cert))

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
	RegisterHandler(database)(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d (body: %s)", rec.Code, rec.Body.String())
	}
}

// TestGetDscAction_Success_OK verifies that GetDscAction returns NodeStatus=OK
// when the thumbprint sent by the node matches the stored MOF.
func TestGetDscAction_Success_OK(t *testing.T) {
	database := setupDSCIntegrationDB(t)
	testutil.InjectShared(t, database, true)

	cert := testutil.GenDSCClientCert(t)
	thumb := thumbprintOf(t, cert)
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state) VALUES (?, ?, ?, ?)`,
		dscAgentID, dscNodeName, thumb, "compliant")
	testutil.MustExec(t, database, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`,
		dscAgentID, dscConfigName)

	mof := []byte("instance of MSFT_RoleResource as $ref { ResourceID = \"[xWebSite]demo\"; };")
	testutil.MustExec(t, database, `INSERT INTO configuration_model (name, mof_file, uploaded_by) VALUES (?, ?, ?)`,
		dscConfigName, mof, "test")

	checksum := sha256SumHex(mof)
	body := fmt.Sprintf(`{"ClientStatus":[{"ConfigurationName":%q,"Checksum":%q,"ChecksumAlgorithm":"SHA-256"}]}`,
		dscConfigName, checksum)

	req := httptest.NewRequest(http.MethodPost,
		"/PSDSCPullServer.svc/Nodes(AgentId='"+dscAgentID+"')/GetDscAction",
		strings.NewReader(body))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	rec := httptest.NewRecorder()
	GetDscActionNodeHandlerWithId(store.NewNodeStore(database, ""), rec, req, dscAgentID)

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
	testutil.InjectShared(t, database, false) // client-certificate validation disabled

	// A registered node must exist for the lifecycle / not-deleted checks.
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, state) VALUES (?, ?, ?)`,
		dscAgentID, dscNodeName, "compliant")
	testutil.MustExec(t, database, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`,
		dscAgentID, dscConfigName)

	// Attacker-controlled ConfigurationName / Checksum carrying embedded CR/LF.
	const injectedConfigName = "cfg\nFAKE"
	const injectedChecksum = "sum\nFAKE"
	if !strings.Contains(injectedConfigName, "\n") || !strings.Contains(injectedChecksum, "\n") {
		t.Fatal("test setup: injected values must contain a newline")
	}
	mof := []byte("instance of MSFT_RoleResource as $ref { ResourceID = \"[xWebSite]demo\"; };")
	testutil.MustExec(t, database, `INSERT INTO configuration_model (name, mof_file, uploaded_by) VALUES (?, ?, ?)`,
		injectedConfigName, mof, "test")

	body := fmt.Sprintf(`{"ClientStatus":[{"ConfigurationName":%q,"Checksum":%q,"ChecksumAlgorithm":"SHA-256"}]}`,
		injectedConfigName, injectedChecksum)

	// Production logs via log/slog (OPT4/F25). The ConfigurationName / Checksum
	// are written by the MOF-lookup branch in getdscaction_helpers.go through
	// logs.Debugf, so capture at debug level to exercise that path and verify the
	// injected newlines are sanitized (SanitizeLogMessage turns them into spaces).
	var buf bytes.Buffer
	savedLogger := logs.CurrentSlog()
	logs.SetupSlog("debug", "text")
	logs.SetTestWriter(&buf)
	t.Cleanup(func() {
		logs.SetTestWriter(nil)
		logs.SetSlog(savedLogger)
	})

	req := httptest.NewRequest(http.MethodPost,
		"/PSDSCPullServer.svc/Nodes(AgentId='"+dscAgentID+"')/GetDscAction",
		strings.NewReader(body))
	req.SetPathValue("node", "Nodes(AgentId='"+dscAgentID+"')")

	rec := httptest.NewRecorder()
	GetDscActionNodeHandlerWithId(store.NewNodeStore(database, ""), rec, req, dscAgentID)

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
	testutil.InjectShared(t, database, true)

	cert := testutil.GenDSCClientCert(t)
	thumb := thumbprintOf(t, cert)
	// The node last applied a failing report -> state='Failure'.
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state, has_error_last_report) VALUES (?, ?, ?, ?, ?)`,
		dscAgentID, dscNodeName, thumb, "Failure", 1)
	testutil.MustExec(t, database, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`,
		dscAgentID, dscConfigName)

	mof := []byte("instance of MSFT_RoleResource as $ref { ResourceID = \"[xWebSite]demo\"; };")
	testutil.MustExec(t, database, `INSERT INTO configuration_model (name, mof_file, uploaded_by) VALUES (?, ?, ?)`,
		dscConfigName, mof, "test")

	checksum := sha256SumHex(mof)
	body := fmt.Sprintf(`{"ClientStatus":[{"ConfigurationName":%q,"Checksum":%q,"ChecksumAlgorithm":"SHA-256"}]}`,
		dscConfigName, checksum)

	req := httptest.NewRequest(http.MethodPost,
		"/PSDSCPullServer.svc/Nodes(AgentId='"+dscAgentID+"')/GetDscAction",
		strings.NewReader(body))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	rec := httptest.NewRecorder()
	GetDscActionNodeHandlerWithId(store.NewNodeStore(database, ""), rec, req, dscAgentID)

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

// TestGetDscAction_StoredHashUsed verifies the item-8 read path: when
// configuration_model.mof_sha256 is populated, the GetDscAction comparison uses
// it (matching the checksum the node sends) and returns OK. Unlike
// TestGetDscAction_Success_OK (which seeds the config without the column and so
// exercises the blob fallback), this proves the column is the value compared.
func TestGetDscAction_StoredHashUsed(t *testing.T) {
	database := setupDSCIntegrationDB(t)
	testutil.InjectShared(t, database, true)

	cert := testutil.GenDSCClientCert(t)
	thumb := thumbprintOf(t, cert)
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state) VALUES (?, ?, ?, ?)`,
		dscAgentID, dscNodeName, thumb, "compliant")
	testutil.MustExec(t, database, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`,
		dscAgentID, dscConfigName)

	mof := []byte("instance of MSFT_RoleResource as $ref { ResourceID = \"[xWebSite]demo\"; };")
	sum := sha256.Sum256(mof)
	checksum := strings.ToUpper(hex.EncodeToString(sum[:]))
	// Populate the stored checksum column (item 8) so the comparison reads it.
	testutil.MustExec(t, database, `INSERT INTO configuration_model (name, mof_file, mof_sha256, uploaded_by) VALUES (?, ?, ?, ?)`,
		dscConfigName, mof, checksum, "test")

	body := fmt.Sprintf(`{"ClientStatus":[{"ConfigurationName":%q,"Checksum":%q,"ChecksumAlgorithm":"SHA-256"}]}`,
		dscConfigName, checksum)

	req := httptest.NewRequest(http.MethodPost,
		"/PSDSCPullServer.svc/Nodes(AgentId='"+dscAgentID+"')/GetDscAction",
		strings.NewReader(body))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	rec := httptest.NewRecorder()
	GetDscActionNodeHandlerWithId(store.NewNodeStore(database, ""), rec, req, dscAgentID)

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
	if len(resp.Details) != 1 || resp.Details[0].Status != "OK" {
		t.Fatalf("unexpected details: %+v", resp.Details)
	}
}

// TestGetDscAction_403_CertMismatch verifies that a client cert that does not
// match the node's registered thumbprint is refused with 403.
func TestGetDscAction_403_CertMismatch(t *testing.T) {
	database := setupDSCIntegrationDB(t)
	testutil.InjectShared(t, database, true)

	cert := testutil.GenDSCClientCert(t)
	// Register a thumbprint DIFFERENT from the presented cert's.
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state) VALUES (?, ?, ?, ?)`,
		dscAgentID, dscNodeName, "aabbccddeeff00112233445566778899aabbccdd", "compliant")
	testutil.MustExec(t, database, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`,
		dscAgentID, dscConfigName)

	req := httptest.NewRequest(http.MethodPost,
		"/PSDSCPullServer.svc/Nodes(AgentId='"+dscAgentID+"')/GetDscAction",
		strings.NewReader(`{"ClientStatus":[]}`))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	rec := httptest.NewRecorder()
	GetDscActionNodeHandlerWithId(store.NewNodeStore(database, ""), rec, req, dscAgentID)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d (body: %s)", rec.Code, rec.Body.String())
	}
}

// TestConfigurationContent_Success verifies that ConfigurationContent serves the
// MOF and returns the expected SHA-256 Checksum header.
func TestConfigurationContent_Success(t *testing.T) {
	database := setupDSCIntegrationDB(t)
	testutil.InjectShared(t, database, true)

	cert := testutil.GenDSCClientCert(t)
	thumb := thumbprintOf(t, cert)
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state) VALUES (?, ?, ?, ?)`,
		dscAgentID, dscNodeName, thumb, "compliant")
	testutil.MustExec(t, database, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`,
		dscAgentID, dscConfigName)

	mof := []byte("instance of MSFT_RoleResource as $ref { ResourceID = \"[xWebSite]demo\"; };")
	testutil.MustExec(t, database, `INSERT INTO configuration_model (name, mof_file, uploaded_by) VALUES (?, ?, ?)`,
		dscConfigName, mof, "test")

	req := httptest.NewRequest(http.MethodGet,
		"/PSDSCPullServer.svc/Nodes(AgentId='"+dscAgentID+"')/Configurations(ConfigurationName='"+dscConfigName+"')/ConfigurationContent",
		nil)
	req.SetPathValue("node", "Nodes(AgentId='"+dscAgentID+"')")
	req.SetPathValue("config", "Configurations(ConfigurationName='"+dscConfigName+"')")
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	rec := httptest.NewRecorder()
	ConfigurationContentHandler(store.NewNodeStore(database, ""), rec, req)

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
	testutil.InjectShared(t, database, true)

	cert := testutil.GenDSCClientCert(t)
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state) VALUES (?, ?, ?, ?)`,
		dscAgentID, dscNodeName, "aabbccddeeff00112233445566778899aabbccdd", "compliant")
	testutil.MustExec(t, database, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`,
		dscAgentID, dscConfigName)

	req := httptest.NewRequest(http.MethodGet,
		"/PSDSCPullServer.svc/Nodes(AgentId='"+dscAgentID+"')/Configurations(ConfigurationName='"+dscConfigName+"')/ConfigurationContent",
		nil)
	req.SetPathValue("node", "Nodes(AgentId='"+dscAgentID+"')")
	req.SetPathValue("config", "Configurations(ConfigurationName='"+dscConfigName+"')")
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	rec := httptest.NewRecorder()
	ConfigurationContentHandler(store.NewNodeStore(database, ""), rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d (body: %s)", rec.Code, rec.Body.String())
	}
}

// TestConfigurationContent_403_UnknownAgent verifies that an agentId unknown in
// the DB (or orphaned) is refused with 403: the identity binding fails because
// the node does not exist.
func TestConfigurationContent_403_UnknownAgent(t *testing.T) {
	database := setupDSCIntegrationDB(t)
	testutil.InjectShared(t, database, true)

	cert := testutil.GenDSCClientCert(t)
	// No agents row for dscAgentID: verifyNodeCertBinding finds no registered
	// thumbprint => refusal.
	req := httptest.NewRequest(http.MethodGet,
		"/PSDSCPullServer.svc/Nodes(AgentId='"+dscAgentID+"')/Configurations(ConfigurationName='"+dscConfigName+"')/ConfigurationContent",
		nil)
	req.SetPathValue("node", "Nodes(AgentId='"+dscAgentID+"')")
	req.SetPathValue("config", "Configurations(ConfigurationName='"+dscConfigName+"')")
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	rec := httptest.NewRecorder()
	ConfigurationContentHandler(store.NewNodeStore(database, ""), rec, req)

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
	testutil.InjectShared(t, database, true)

	cert := testutil.GenDSCClientCert(t)
	thumb := thumbprintOf(t, cert)
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state) VALUES (?, ?, ?, ?)`,
		dscAgentID, dscNodeName, thumb, "compliant")
	// The configuration exists but no agent_configurations row binds it to the node.
	testutil.MustExec(t, database, `INSERT INTO configuration_model (name, uploaded_by, mof_file) VALUES (?, 'test', ?)`, dscConfigName, []byte("mof"))

	req := httptest.NewRequest(http.MethodGet,
		"/PSDSCPullServer.svc/Nodes(AgentId='"+dscAgentID+"')/Configurations(ConfigurationName='"+dscConfigName+"')/ConfigurationContent",
		nil)
	req.SetPathValue("node", "Nodes(AgentId='"+dscAgentID+"')")
	req.SetPathValue("config", "Configurations(ConfigurationName='"+dscConfigName+"')")
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	rec := httptest.NewRecorder()
	ConfigurationContentHandler(store.NewNodeStore(database, ""), rec, req)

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
	testutil.MustExec(t, database, `INSERT INTO modules (name, version, checksum, zip_blob) VALUES (?, ?, ?, ?)`,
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
	testutil.MustExec(t, database, `INSERT INTO modules (name, version, checksum, zip_blob) VALUES (?, ?, ?, ?)`,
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

// TestModuleDownload_Quarantined_403 verifies that a node whose client
// certificate resolves to a registered, tagless node (quarantined, R3) is refused
// the module, exactly like ConfigurationContent (F4).
func TestModuleDownload_Quarantined_403(t *testing.T) {
	database := setupDSCIntegrationDB(t)
	testutil.SeedMembershipForTagTest(t, database)
	testutil.InjectShared(t, database, true)

	cert := testutil.GenDSCClientCert(t)
	thumb := thumbprintOf(t, cert)
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state) VALUES (?, ?, ?, ?)`,
		dscAgentID, dscNodeName, thumb, "compliant")

	zip := []byte("PK\x03\x04fake-dsc-module-zip-content")
	checksum := base64.StdEncoding.EncodeToString(zip)
	testutil.MustExec(t, database, `INSERT INTO modules (name, version, checksum, zip_blob) VALUES (?, ?, ?, ?)`,
		dscModuleName, dscModuleVersion, checksum, zip)

	req := httptest.NewRequest(http.MethodGet,
		"/PSDSCPullServer.svc/Modules(ModuleName='"+dscModuleName+"')/ModuleContent?ModuleName="+dscModuleName+"&ModuleVersion="+dscModuleVersion,
		nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	rec := httptest.NewRecorder()
	ModuleDownloadHandler(database)(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for a quarantined node, got %d (body: %s)", rec.Code, rec.Body.String())
	}
}

// TestModuleDownload_Gated_403 verifies that a node in a ring whose gate is closed
// (no persisted decision) is refused the module (F4).
func TestModuleDownload_Gated_403(t *testing.T) {
	database := setupDSCIntegrationDB(t)
	seedGatedRingForTest(t, database)
	testutil.InjectShared(t, database, true)

	cert := testutil.GenDSCClientCert(t)
	thumb := thumbprintOf(t, cert)
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state, effective_group_id, quarantined) VALUES (?, ?, ?, ?, 1, 0)`,
		dscAgentID, dscNodeName, thumb, "compliant")
	testutil.MustExec(t, database, `INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES (?, ?, ?)`,
		dscAgentID, "environment", "dev")

	zip := []byte("PK\x03\x04fake-dsc-module-zip-content")
	checksum := base64.StdEncoding.EncodeToString(zip)
	testutil.MustExec(t, database, `INSERT INTO modules (name, version, checksum, zip_blob) VALUES (?, ?, ?, ?)`,
		dscModuleName, dscModuleVersion, checksum, zip)

	req := httptest.NewRequest(http.MethodGet,
		"/PSDSCPullServer.svc/Modules(ModuleName='"+dscModuleName+"')/ModuleContent?ModuleName="+dscModuleName+"&ModuleVersion="+dscModuleVersion,
		nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	rec := httptest.NewRecorder()
	ModuleDownloadHandler(database)(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for a gated node, got %d (body: %s)", rec.Code, rec.Body.String())
	}
}

// TestModuleDownload_OpenRing_200 verifies that a node in a ring whose gate policy
// is disabled (open) is served normally, so the new quitantine/gate checks do not
// over-block a legitimate node (F4).
func TestModuleDownload_OpenRing_200(t *testing.T) {
	database := setupDSCIntegrationDB(t)
	seedGatedRingForTest(t, database)
	// Disable ring 1's gate: the persisted decision is irrelevant, the ring opens.
	testutil.MustExec(t, database, `INSERT INTO group_rollout_policy (group_id, gate_enabled, promotion_mode, promotion_percent, failure_tolerance_percent, observation_minutes) VALUES (1, 0, 'automatic', 100, 10, 0)`)
	testutil.InjectShared(t, database, true)

	cert := testutil.GenDSCClientCert(t)
	thumb := thumbprintOf(t, cert)
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state, effective_group_id, quarantined) VALUES (?, ?, ?, ?, 1, 0)`,
		dscAgentID, dscNodeName, thumb, "compliant")
	testutil.MustExec(t, database, `INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES (?, ?, ?)`,
		dscAgentID, "environment", "dev")

	zip := []byte("PK\x03\x04fake-dsc-module-zip-content")
	checksum := base64.StdEncoding.EncodeToString(zip)
	testutil.MustExec(t, database, `INSERT INTO modules (name, version, checksum, zip_blob) VALUES (?, ?, ?, ?)`,
		dscModuleName, dscModuleVersion, checksum, zip)

	req := httptest.NewRequest(http.MethodGet,
		"/PSDSCPullServer.svc/Modules(ModuleName='"+dscModuleName+"')/ModuleContent?ModuleName="+dscModuleName+"&ModuleVersion="+dscModuleVersion,
		nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	rec := httptest.NewRecorder()
	ModuleDownloadHandler(database)(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for an open ring, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	if got := rec.Body.String(); got != string(zip) {
		t.Fatalf("expected module zip %q, got %q", string(zip), got)
	}
}

// TestModuleDownload_NoCert_Unchanged verifies that a request without a client
// certificate (mTLS off / bypass mode) is served exactly as before, with no
// quarantine or gate check (F4).
func TestModuleDownload_NoCert_Unchanged(t *testing.T) {
	database := setupDSCIntegrationDB(t)

	zip := []byte("PK\x03\x04fake-dsc-module-zip-content")
	checksum := base64.StdEncoding.EncodeToString(zip)
	testutil.MustExec(t, database, `INSERT INTO modules (name, version, checksum, zip_blob) VALUES (?, ?, ?, ?)`,
		dscModuleName, dscModuleVersion, checksum, zip)

	req := httptest.NewRequest(http.MethodGet,
		"/PSDSCPullServer.svc/Modules(ModuleName='"+dscModuleName+"')/ModuleContent?ModuleName="+dscModuleName+"&ModuleVersion="+dscModuleVersion,
		nil)
	rec := httptest.NewRecorder()
	ModuleDownloadHandler(database)(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 without a client certificate, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	if got := rec.Body.String(); got != string(zip) {
		t.Fatalf("expected module zip %q, got %q", string(zip), got)
	}
}

// TestRegisterHandler_NoConfigLink_WhenAgentNotCreated verifies that when agent
// creation fails (upsert errors), the handler does NOT create a configuration
// link (agent_configurations). Without this guard, the INSERT referenced a
// nonexistent agent_id and violated the FOREIGN KEY in MSSQL production
// ("Failed to assign node configuration", FK__agent_con__agent__0B91BA14).
func TestRegisterHandler_NoConfigLink_WhenAgentNotCreated(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	// Re-create the agents table with a NOT NULL column without a default that
	// upsertAgent does not provide: the agent INSERT fails, simulating an agent
	// creation failure (as seen in production). Also re-attach agent_configurations
	// (without FK, to observe the guard's behavior independently of the constraint).
	testutil.MustExec(t, database, `DROP TABLE agents`)
	testutil.MustExec(t, database, `CREATE TABLE agents (
		agent_id TEXT PRIMARY KEY,
		internal_dsc_id TEXT,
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
		config_apply_state TEXT NOT NULL DEFAULT 'unknown',
		config_apply_checked_at TIMESTAMP NULL,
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
	testutil.MustExec(t, database, `CREATE TABLE agent_configurations (
		agent_id TEXT,
		configuration_name TEXT,
		PRIMARY KEY (agent_id, configuration_name)
	)`)
	injectDSCShared(t, database, "sqlite", dscRegKey, true)

	cert := testutil.GenDSCClientCert(t)
	thumb := thumbprintOf(t, cert)
	// No ConfigurationNames: the "new node without config" path that tried to assign
	// the default config (node_name).
	body := []byte(fmt.Sprintf(`{"AgentInformation":{"NodeName":%q,"LCMVersion":"1.0"},"RegistrationInformation":{"RegistrationMessageType":"Initial","CertificateInformation":{"Thumbprint":%q}}}`,
		dscRegNodeName, thumb))

	rec := httptest.NewRecorder()
	RegisterHandler(database)(rec, dscRegisterRequest(t, body, dscRegAgentID, cert))

	// The node must not believe it is registered.
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	var cfgCount int
	if err := database.QueryRow(`SELECT COUNT(*) FROM agent_configurations WHERE agent_id = ?`, dscRegAgentID).Scan(&cfgCount); err != nil {
		t.Fatalf("query agent_configurations: %v", err)
	}
	if cfgCount != 0 {
		t.Fatalf("expected 0 linked configurations for an uncreated agent, got %d", cfgCount)
	}
}
