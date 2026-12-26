package dscpm

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/names"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/netclient"
)

// TestEmptyClientStatusSerialisesAsEmptyArray is the R1 regression: when the
// agent has no bound configurations the GetDscAction body must serialise as
// {"ClientStatus":[]} (an empty array), never null, so the server learns the
// node's bound names on the first cycle.
func TestEmptyClientStatusSerialisesAsEmptyArray(t *testing.T) {
	req := GetDscActionRequest{ClientStatus: []ClientStatus{}}
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(body), `"ClientStatus":[]`) {
		t.Fatalf("body = %s, want ClientStatus to serialise as an empty array", body)
	}
	if strings.Contains(string(body), `"ClientStatus":null`) {
		t.Fatalf("body = %s, ClientStatus must not be null", body)
	}
}

const (
	// testAgentID is a valid GUID used by the tests (the LCM AgentId is a GUID).
	testAgentID = "11111111-1111-1111-1111-111111111111"
	testJobID   = "22222222-2222-2222-2222-222222222222"
)

// serverCA writes the httptest TLS server's certificate to a PEM file so the
// client can trust it (no InsecureSkipVerify anywhere).
func serverCA(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}
	return path
}

// testServer wraps an httptest server that mimics the MS-DSCPM server side: it
// validates the registration signature and the request URL shapes and records
// what it received.
type testServer struct {
	srv      *httptest.Server
	key      []byte
	gotAuth  atomic.Value // string
	gotXMS   atomic.Value // string
	gotBody  atomic.Value // []byte
	gotPath  atomic.Value // string
	handlers map[string]http.HandlerFunc
}

// newTestServer starts an httptest TLS server with the given registration key and
// route handlers keyed by "METHOD path" (without the Host). Unknown routes 404.
func newTestServer(t *testing.T, key string) *testServer {
	t.Helper()
	ts := &testServer{key: []byte(key), handlers: map[string]http.HandlerFunc{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/PSDSCPullServer.svc/", func(w http.ResponseWriter, r *http.Request) {
		ts.record(r)
		key := r.Method + " " + r.URL.Path
		if h, ok := ts.handlers[key]; ok {
			h(w, r)
			return
		}
		http.NotFound(w, r)
	})
	ts.srv = httptest.NewTLSServer(mux)
	t.Cleanup(ts.srv.Close)
	return ts
}

// record captures the last request's auth, date, body and path for assertions,
// then restores the body so the handler can still read it.
func (ts *testServer) record(r *http.Request) {
	ts.gotAuth.Store(r.Header.Get("Authorization"))
	ts.gotXMS.Store(r.Header.Get("x-ms-date"))
	var buf bytes.Buffer
	if _, _ = io.Copy(&buf, r.Body); buf.Len() > 0 {
		ts.gotBody.Store(buf.Bytes())
	}
	r.Body = io.NopCloser(bytes.NewReader(buf.Bytes()))
	ts.gotPath.Store(r.URL.Path)
}

// assertValidSignature verifies the Shared signature against the store's key.
func (ts *testServer) assertValidSignature(t *testing.T, body []byte, xmsDate, auth string) {
	t.Helper()
	bodyHash := sha256.Sum256(body)
	sig := hmac.New(sha256.New, ts.key)
	sig.Write([]byte(base64.StdEncoding.EncodeToString(bodyHash[:]) + "\n" + xmsDate))
	expected := base64.StdEncoding.EncodeToString(sig.Sum(nil))
	got := strings.TrimPrefix(auth, "Shared ")
	if !hmac.Equal([]byte(got), []byte(expected)) {
		t.Fatalf("invalid signature: got %q want %q", got, expected)
	}
}

// newClient builds a dscpm.Client pointed at ts.srv, trusting its CA.
func (ts *testServer) newClient(t *testing.T) *Client {
	t.Helper()
	return ts.newClientOpts(t, nil)
}

// newClientOpts builds a dscpm.Client pointed at ts.srv with custom netclient
// options (e.g. a smaller MaxResponseBytes).
func (ts *testServer) newClientOpts(t *testing.T, mutate func(*netclient.Options)) *Client {
	t.Helper()
	opts := netclient.Options{
		CAFile:          serverCA(t, ts.srv),
		ConnectTimeout:  2 * time.Second,
		ResponseTimeout: 3 * time.Second,
		Retry:           netclient.RetryOptions{MaxRetries: 0},
	}
	if mutate != nil {
		mutate(&opts)
	}
	hc, err := netclient.New(opts)
	if err != nil {
		t.Fatalf("netclient.New: %v", err)
	}
	return New(hc, ts.srv.URL+"/PSDSCPullServer.svc")
}

func TestRegisterURLAndSignature(t *testing.T) {
	key := "test-registration-key"
	ts := newTestServer(t, key)
	ts.handlers["PUT /PSDSCPullServer.svc/Nodes(AgentId='"+testAgentID+"')"] = func(w http.ResponseWriter, r *http.Request) {
		ts.assertValidSignature(t, mustBody(t, ts.gotBody), ts.gotXMS.Load().(string), ts.gotAuth.Load().(string))
		json.NewEncoder(w).Encode(RegisterResponse{AgentId: testAgentID})
	}
	c := ts.newClient(t)
	got, err := c.Register(context.Background(), testAgentID, RegisterRequest{
		AgentInformation: AgentInfo{NodeName: "web-01", LCMVersion: "3.0.0"},
		RegistrationInformation: RegistrationInfo{
			RegistrationMessageType: "Initial",
			CertificateInformation:  CertInfo{Thumbprint: "abc", Subject: "CN=web-01"},
		},
	}, []byte(key))
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if got != testAgentID {
		t.Fatalf("Register = %q, want %s", got, testAgentID)
	}
	if p := ts.gotPath.Load().(string); p != "/PSDSCPullServer.svc/Nodes(AgentId='"+testAgentID+"')" {
		t.Fatalf("path = %q", p)
	}
}

func TestRegisterServerError(t *testing.T) {
	ts := newTestServer(t, "key")
	ts.handlers["PUT /PSDSCPullServer.svc/Nodes(AgentId='"+testAgentID+"')"] = func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "Unauthorized: invalid signature", http.StatusUnauthorized)
	}
	c := ts.newClient(t)
	_, err := c.Register(context.Background(), testAgentID, RegisterRequest{}, []byte("key"))
	if err == nil {
		t.Fatalf("Register should fail on 401")
	}
	if statusCode(err) != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", statusCode(err))
	}
}

func TestGetDscAction(t *testing.T) {
	ts := newTestServer(t, "key")
	ts.handlers["POST /PSDSCPullServer.svc/Nodes(AgentId='"+testAgentID+"')/GetDscAction"] = func(w http.ResponseWriter, r *http.Request) {
		var req GetDscActionRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode GetDscAction body: %v", err)
		}
		if len(req.ClientStatus) != 1 || req.ClientStatus[0].ConfigurationName != "web" {
			t.Errorf("ClientStatus = %+v", req.ClientStatus)
		}
		w.Header().Set("ProtocolVersion", "2.0")
		json.NewEncoder(w).Encode(GetDscActionResponse{
			NodeStatus: "OK",
			Details:    []ActionDetail{{ConfigurationName: "web", Status: "OK"}},
		})
	}
	c := ts.newClient(t)
	resp, hdr, err := c.GetDscAction(context.Background(), testAgentID, []ClientStatus{
		{Checksum: "abc", ChecksumAlgorithm: "SHA-256", ConfigurationName: "web"},
	})
	if err != nil {
		t.Fatalf("GetDscAction: %v", err)
	}
	if resp.NodeStatus != "OK" {
		t.Fatalf("NodeStatus = %q", resp.NodeStatus)
	}
	if len(resp.Details) != 1 || resp.Details[0].Status != "OK" {
		t.Fatalf("Details = %+v", resp.Details)
	}
	if hdr.Get("ProtocolVersion") != "2.0" {
		t.Fatalf("ProtocolVersion = %q", hdr.Get("ProtocolVersion"))
	}
}

func TestConfigurationContent(t *testing.T) {
	mof := []byte("// MOF content")
	ts := newTestServer(t, "key")
	ts.handlers["GET /PSDSCPullServer.svc/Nodes(AgentId='"+testAgentID+"')/Configurations(ConfigurationName='web')/ConfigurationContent"] = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Checksum", "ABCDEF")
		w.Header().Set("ChecksumAlgorithm", "SHA-256")
		w.Header().Set("DSC-certificateRotation", "True")
		w.Write(mof)
	}
	c := ts.newClient(t)
	data, hdr, err := c.ConfigurationContent(context.Background(), testAgentID, "web")
	if err != nil {
		t.Fatalf("ConfigurationContent: %v", err)
	}
	if !bytes.Equal(data, mof) {
		t.Fatalf("body = %q", data)
	}
	if hdr.Get("Checksum") != "ABCDEF" {
		t.Fatalf("checksum = %q", hdr.Get("Checksum"))
	}
	if !c.RotationRequested() || c.RotationRequested() {
		t.Fatalf("the certificate-rotation hint must be given once")
	}
}

func TestModuleContent(t *testing.T) {
	zip := []byte("PK\x03\x04zip")
	ts := newTestServer(t, "key")
	ts.handlers["GET /PSDSCPullServer.svc/Modules(ModuleName='xPSDesiredStateConfiguration',ModuleVersion='2.0.0')/ModuleContent"] = func(w http.ResponseWriter, r *http.Request) {
		if cs := r.URL.Query().Get("Checksum"); cs != "DEADBEEF" {
			t.Errorf("Checksum query = %q", cs)
		}
		w.Header().Set("Checksum", "DEADBEEF")
		w.Write(zip)
	}
	c := ts.newClient(t)
	data, hdr, err := c.ModuleContent(context.Background(), "xPSDesiredStateConfiguration", "2.0.0", "DEADBEEF")
	if err != nil {
		t.Fatalf("ModuleContent: %v", err)
	}
	if !bytes.Equal(data, zip) {
		t.Fatalf("body = %q", data)
	}
	if hdr.Get("Checksum") != "DEADBEEF" {
		t.Fatalf("checksum = %q", hdr.Get("Checksum"))
	}
}

// TestModuleContentEscapesChecksum ensures the Checksum query parameter is
// URL-escaped, so a checksum cannot inject a query separator or fragment (S4).
func TestModuleContentEscapesChecksum(t *testing.T) {
	zip := []byte("z")
	ts := newTestServer(t, "key")
	ts.handlers["GET /PSDSCPullServer.svc/Modules(ModuleName='m',ModuleVersion='1.0')/ModuleContent"] = func(w http.ResponseWriter, r *http.Request) {
		if cs := r.URL.Query().Get("Checksum"); cs != "ab+/" {
			t.Errorf("decoded Checksum = %q, want ab+/", cs)
		}
		w.Header().Set("Checksum", "ab+/")
		w.Write(zip)
	}
	c := ts.newClient(t)
	// "ab+/" is a valid base64 digest whose unescaped form would be decoded with a
	// "+" turned into a space by query parsing; escaping keeps it intact.
	if _, _, err := c.ModuleContent(context.Background(), "m", "1.0", "ab+/"); err != nil {
		t.Fatalf("ModuleContent: %v", err)
	}
}

func TestSendReport(t *testing.T) {
	ts := newTestServer(t, "key")
	ts.handlers["POST /PSDSCPullServer.svc/Nodes(AgentId='"+testAgentID+"')/SendReport"] = func(w http.ResponseWriter, r *http.Request) {
		var rep Report
		if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
			t.Errorf("decode report: %v", err)
		}
		if rep.JobId != testJobID {
			t.Errorf("JobId = %q", rep.JobId)
		}
		w.Header().Set("ProtocolVersion", "2.0")
		w.WriteHeader(http.StatusCreated)
	}
	c := ts.newClient(t)
	hdr, err := c.SendReport(context.Background(), testAgentID, Report{JobId: testJobID, ReportFormatVersion: "2.0"})
	if err != nil {
		t.Fatalf("SendReport: %v", err)
	}
	if hdr.Get("ProtocolVersion") != "2.0" {
		t.Fatalf("ProtocolVersion = %q", hdr.Get("ProtocolVersion"))
	}
}

func TestCertificateRotation(t *testing.T) {
	ts := newTestServer(t, "key")
	ts.handlers["POST /PSDSCPullServer.svc/Nodes(AgentId='"+testAgentID+"')/CertificateRotation"] = func(w http.ResponseWriter, r *http.Request) {
		var req RotationRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode rotation: %v", err)
		}
		if req.RotationInformation.CertificateInformation.Thumbprint != "newthumb" {
			t.Errorf("thumbprint = %q", req.RotationInformation.CertificateInformation.Thumbprint)
		}
		w.Header().Set("ProtocolVersion", "2.0")
		w.WriteHeader(http.StatusCreated)
	}
	c := ts.newClient(t)
	hdr, err := c.CertificateRotation(context.Background(), testAgentID, CertInfo{Thumbprint: "newthumb", Subject: "CN=web-01"})
	if err != nil {
		t.Fatalf("CertificateRotation: %v", err)
	}
	if hdr.Get("ProtocolVersion") != "2.0" {
		t.Fatalf("ProtocolVersion = %q", hdr.Get("ProtocolVersion"))
	}
}

func TestURLSegmentEscaping(t *testing.T) {
	c := &Client{hc: nil, base: "https://host/PSDSCPullServer.svc"}
	if got := c.registerURL(nodesSegment(testAgentID)); got != "https://host/PSDSCPullServer.svc/Nodes(AgentId='"+testAgentID+"')" {
		t.Fatalf("registerURL = %q", got)
	}
	if got := c.configURL(nodesSegment(testAgentID), configSegment("web")); got != "https://host/PSDSCPullServer.svc/Nodes(AgentId='"+testAgentID+"')/Configurations(ConfigurationName='web')/ConfigurationContent" {
		t.Fatalf("configURL = %q", got)
	}
	if got := c.moduleURL(modulesSegment("m", "1.0")); got != "https://host/PSDSCPullServer.svc/Modules(ModuleName='m',ModuleVersion='1.0')/ModuleContent" {
		t.Fatalf("moduleURL = %q", got)
	}
}

func TestGetReports(t *testing.T) {
	report := []byte(`{"JobId":"job-1","Status":"Success"}`)
	ts := newTestServer(t, "key")
	ts.handlers["GET /PSDSCPullServer.svc/Nodes(AgentId='"+testAgentID+"')/Reports(JobId='"+testJobID+"')"] = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ProtocolVersion", "2.0")
		w.Write(report)
	}
	c := ts.newClient(t)
	data, hdr, err := c.GetReports(context.Background(), testAgentID, testJobID)
	if err != nil {
		t.Fatalf("GetReports: %v", err)
	}
	if !bytes.Equal(data, report) {
		t.Fatalf("body = %q", data)
	}
	if hdr.Get("ProtocolVersion") != "2.0" {
		t.Fatalf("ProtocolVersion = %q", hdr.Get("ProtocolVersion"))
	}
}

// TestConfigurationContentChunked verifies a chunked MOF body (ContentLength -1)
// is read in full, not silently truncated (S4).
func TestConfigurationContentChunked(t *testing.T) {
	mof := []byte("// a chunked MOF body\n" + strings.Repeat(";", 2048))
	ts := newTestServer(t, "key")
	ts.handlers["GET /PSDSCPullServer.svc/Nodes(AgentId='"+testAgentID+"')/Configurations(ConfigurationName='web')/ConfigurationContent"] = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Checksum", "DEADBEEF")
		w.Header().Set("ChecksumAlgorithm", "SHA-256")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush() // force chunked (no Content-Length)
		w.Write(mof)
	}
	c := ts.newClient(t)
	data, _, err := c.ConfigurationContent(context.Background(), testAgentID, "web")
	if err != nil {
		t.Fatalf("ConfigurationContent: %v", err)
	}
	if !bytes.Equal(data, mof) {
		t.Fatalf("body = %d bytes, want %d", len(data), len(mof))
	}
}

// TestConfigurationContentOversize verifies an over-limit MOF body is rejected.
func TestConfigurationContentOversize(t *testing.T) {
	ts := newTestServer(t, "key")
	ts.handlers["GET /PSDSCPullServer.svc/Nodes(AgentId='"+testAgentID+"')/Configurations(ConfigurationName='web')/ConfigurationContent"] = func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(strings.Repeat("x", 4096)))
	}
	c := ts.newClientOpts(t, func(o *netclient.Options) { o.MaxResponseBytes = 1024 })
	if _, _, err := c.ConfigurationContent(context.Background(), testAgentID, "web"); err == nil {
		t.Fatalf("ConfigurationContent should fail on oversize body")
	}
}

// TestRejectsHostileNames ensures a hostile configuration name/agent id never
// reaches the wire (S3, S7, T1).
func TestRejectsHostileNames(t *testing.T) {
	ts := newTestServer(t, "key")
	c := ts.newClient(t)
	hostile := []string{"", "web'", "web;", "..", "CON", "a b", "web/../../etc", "with\u202e", strings.Repeat("a", 129)}
	for _, name := range hostile {
		if _, _, err := c.ConfigurationContent(context.Background(), testAgentID, name); err == nil {
			t.Errorf("ConfigurationContent(config=%q) = nil, want validation error", name)
		} else {
			var nerr *names.Error
			if !asNamesError(err, &nerr) {
				t.Errorf("ConfigurationContent(config=%q): expected *names.Error, got %T", name, err)
			}
		}
	}
	for _, id := range []string{"node-1", "n", "a b", "web'", ""} {
		if _, _, err := c.GetDscAction(context.Background(), id, nil); err == nil {
			t.Errorf("GetDscAction(agent=%q) = nil, want validation error", id)
		}
	}
}

func TestVerifyChecksum(t *testing.T) {
	data := []byte("hello world")
	sum := sha256.Sum256(data)
	hexLower := hex.EncodeToString(sum[:])

	// Match: uppercase hex (what the server sends).
	if got, err := VerifyChecksum(data, hdrWithChecksum(hexLower, "SHA-256")); err != nil {
		t.Fatalf("VerifyChecksum(hex) = %v, want nil", err)
	} else if got != hexLower {
		t.Fatalf("VerifyChecksum = %q, want %q", got, hexLower)
	}
	// Case-insensitive.
	if _, err := VerifyChecksum(data, hdrWithChecksum(strings.ToUpper(hexLower), "SHA-256")); err != nil {
		t.Fatalf("VerifyChecksum(upper) = %v, want nil", err)
	}
	// base64 (legacy module row).
	b64 := base64.StdEncoding.EncodeToString(sum[:])
	if _, err := VerifyChecksum(data, hdrWithChecksum(b64, "SHA-256")); err != nil {
		t.Fatalf("VerifyChecksum(base64) = %v, want nil", err)
	}
	// Mismatch fails closed.
	if _, err := VerifyChecksum(data, hdrWithChecksum("DEADBEEF", "SHA-256")); err == nil {
		t.Fatalf("VerifyChecksum(mismatch) = nil, want error")
	}
	// Missing header fails.
	if _, err := VerifyChecksum(data, http.Header{}); err == nil {
		t.Fatalf("VerifyChecksum(no headers) = nil, want error")
	}
	// Wrong algorithm fails.
	if _, err := VerifyChecksum(data, hdrWithChecksum(hexLower, "SHA-512")); err == nil {
		t.Fatalf("VerifyChecksum(wrong alg) = nil, want error")
	}
}

func hdrWithChecksum(checksum, alg string) http.Header {
	h := http.Header{}
	h.Set("Checksum", checksum)
	h.Set("ChecksumAlgorithm", alg)
	return h
}

func asNamesError(err error, target **names.Error) bool {
	if e, ok := err.(*names.Error); ok {
		*target = e
		return true
	}
	return false
}

// mustBody returns the recorded body as the raw bytes.
func mustBody(t *testing.T, v atomic.Value) []byte {
	t.Helper()
	if v.Load() == nil {
		return nil
	}
	return v.Load().([]byte)
}

// TestHTTPErrorHasNoBody: the body of a refusal is untrusted text; it must not travel
// in the error, which ends in the logs, the state and the reports.
func TestHTTPErrorHasNoBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "SECRET-BODY", http.StatusForbidden)
	}))
	defer srv.Close()
	hc, err := netclient.New(netclient.Options{ServerURL: srv.URL, Transport: http.DefaultTransport.(*http.Transport), MaxResponseBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = New(hc, srv.URL).ConfigurationContent(context.Background(), "11111111-1111-1111-1111-111111111111", "app")
	if HTTPStatus(err) != http.StatusForbidden || strings.Contains(err.Error(), "SECRET-BODY") {
		t.Fatalf("err = %v, want HTTP 403 without the body", err)
	}
}
