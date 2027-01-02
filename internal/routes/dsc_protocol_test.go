package routes

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// The common base of the tests of the DSC protocol (MS-DSCPM). They send the requests of a
// node through the real routes, on the real schema, and check the whole answer: code,
// headers and body. Their names start with TestDSCProtocol_: the CI runs them on SQL Server
// by this prefix. They cannot run in parallel, because config.Current is global.

// dscTestRegistrationKey is the registration key set by testutil.SetupReregServerDB.
const dscTestRegistrationKey = "test-registration-key"

// dscServer is the DSC server of a test. It requires client certificates.
type dscServer struct {
	db  *sql.DB
	mux *http.ServeMux
}

// forEachEngine runs a protocol test on SQLite, then on SQL Server when
// MSSQL_TEST_PASSWORD is set. Each run has its own database.
func forEachEngine(t *testing.T, test func(t *testing.T, s *dscServer)) {
	t.Helper()
	t.Run("sqlite", func(t *testing.T) { test(t, newDSCServer(testutil.SetupReregServerDB(t))) })
	t.Run("mssql", func(t *testing.T) { test(t, newDSCServer(testutil.SetupMSSQLReregServerDB(t))) })
}

// newDSCServer registers the DSC routes on a database whose app config is already set.
func newDSCServer(db *sql.DB) *dscServer {
	config.Current.DSCPullServer.EnableClientCertValidation = config.Ptr(true)
	s := &dscServer{db: db, mux: http.NewServeMux()}
	RegisterDSCRoutes(s.mux, db)
	return s
}

// nodePath returns the address of a node, as the LCM writes it.
func nodePath(agentID string) string { return "Nodes(AgentId='" + agentID + "')" }

// do sends a request through the routes, with the client certificate of a node (nil: no
// certificate). path comes after /PSDSCPullServer.svc/.
func (s *dscServer) do(t *testing.T, method, path string, cert *x509.Certificate, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	return s.send(t, method, path, cert, body, nil)
}

// send is do with more request headers.
func (s *dscServer) send(t *testing.T, method, path string, cert *x509.Certificate, body []byte, headers http.Header) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "/PSDSCPullServer.svc/"+path, bytes.NewReader(body))
	for name, values := range headers {
		req.Header[name] = values
	}
	if cert != nil {
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	}
	rec := httptest.NewRecorder()
	s.mux.ServeHTTP(rec, req)
	return rec
}

// register signs and sends a registration. Without configurations, the server links the
// node to the configuration that has its name.
func (s *dscServer) register(t *testing.T, agentID, nodeName string, cert *x509.Certificate, configurations ...string) *httptest.ResponseRecorder {
	t.Helper()
	return s.registerWithKey(t, dscTestRegistrationKey, agentID, nodeName, cert, configurations...)
}

// registerWithKey is register, signed with another registration key.
func (s *dscServer) registerWithKey(t *testing.T, key, agentID, nodeName string, cert *x509.Certificate, configurations ...string) *httptest.ResponseRecorder {
	t.Helper()
	payload := map[string]any{
		"AgentInformation":        map[string]any{"NodeName": nodeName, "LCMVersion": "2.0"},
		"RegistrationInformation": map[string]any{"RegistrationMessageType": "ConfigurationRepository"},
	}
	if len(configurations) > 0 {
		payload["ConfigurationNames"] = configurations
	}
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("encode the registration: %v", err)
	}
	// Only the headers of this request are used: its address is not the one of the protocol.
	signed := testutil.NewRegisterRequest(t, agentID, body, key)
	return s.send(t, http.MethodPut, nodePath(agentID), cert, body, signed.Header)
}

// publishMOF adds a configuration to the database.
func (s *dscServer) publishMOF(t *testing.T, name string, mof []byte) {
	t.Helper()
	testutil.MustExec(t, s.db, `INSERT INTO configuration_model (name, original_name, uploaded_by, mof_file, mof_sha256) VALUES (?, ?, 'test', ?, ?)`,
		strings.ToLower(name), name, mof, store.MofSHA256(mof))
}

// publishModule adds a module to the database, with the checksum that an upload stores.
func (s *dscServer) publishModule(t *testing.T, name, version string, zip []byte) {
	t.Helper()
	testutil.MustExec(t, s.db, `INSERT INTO modules (name, version, checksum, zip_blob) VALUES (?, ?, ?, ?)`,
		name, version, sha256Hex(zip), zip)
}

// sha256Hex returns the checksum of the protocol: SHA-256 in upper case hexadecimal.
func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// assertStatus stops the test when the answer does not have the expected code.
func assertStatus(t *testing.T, rec *httptest.ResponseRecorder, want int) {
	t.Helper()
	if rec.Code != want {
		t.Fatalf("status = %d, want %d (body: %q)", rec.Code, want, rec.Body.String())
	}
}

// assertHeader checks one header of an answer. An empty value means that it is not sent.
func assertHeader(t *testing.T, rec *httptest.ResponseRecorder, name, want string) {
	t.Helper()
	if got := rec.Header().Get(name); got != want {
		t.Errorf("header %s = %q, want %q", name, got, want)
	}
}

// The base itself: a registered node can download what publishMOF and publishModule add.
func TestDSCServer_ServesWhatIsPublished(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		const agentID = "10000000-0000-0000-0000-000000000001"
		mof, zip := []byte("mof of web01"), []byte("zip of xWebSite")
		s.publishMOF(t, "WEB01", mof)
		s.publishModule(t, "xWebSite", "2.6.0.0", zip)
		cert := testutil.GenDSCClientCert(t)
		assertStatus(t, s.register(t, agentID, "WEB01", cert), http.StatusOK)

		for path, want := range map[string][]byte{
			nodePath(agentID) + "/Configurations(ConfigurationName='WEB01')/ConfigurationContent": mof,
			"Modules(ModuleName='xWebSite',ModuleVersion='2.6.0.0')/ModuleContent":                zip,
		} {
			rec := s.do(t, http.MethodGet, path, cert, nil)
			assertStatus(t, rec, http.StatusOK)
			if !bytes.Equal(rec.Body.Bytes(), want) {
				t.Errorf("GET %s = %q, want %q", path, rec.Body.String(), want)
			}
		}
	})
}
