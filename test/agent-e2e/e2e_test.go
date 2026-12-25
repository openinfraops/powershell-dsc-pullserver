// Package agent_e2e holds end-to-end tests that mount the real server handlers
// in memory (SQLite) and exercise the agent's MS-DSCPM client, using a fake
// certificate provider. This package (and only this one) may import both agent
// and server packages.
//
// These tests are the WP4 acceptance: the agent's dscpm client must speak the
// real MS-DSCPM protocol against an unmodified server (review F1/F4). They run
// on SQLite with a test self-signed certificate and the registration key from
// the test config; no Windows node is involved.
package agent_e2e

import (
	"context"
	"crypto/sha1"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/dscpm"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/netclient"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/routes"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/testutil"
)

const (
	e2eRegKey     = "dsc-registration-test-key-0123456789abcdef"
	e2eAgentID    = "11111111-2222-3333-4444-555555555555"
	e2eNodeName   = "E2E-NODE"
	e2eJobID      = "99999999-8888-7777-6666-555555555555"
	e2eConfigName = "webconfig"
)

// startServer mounts the real DSC routes against a migrated in-memory SQLite DB
// and returns the running server plus the DB for assertions.
func startServer(t *testing.T) (*httptest.Server, *sql.DB) {
	t.Helper()
	db := testutil.SetupMigratedDB(t)
	testutil.InjectShared(t, db, false) // no client-cert validation for the test
	config.Current.Database.Driver = "sqlite"
	config.Current.DSCPullServer.RegistrationKey = e2eRegKey

	mux := http.NewServeMux()
	routes.RegisterDSCRoutes(mux, db)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, db
}

// newAgentClient builds the real dscpm client (the one the agent ships) against
// the in-memory server. The certificate provider is unnecessary because the test
// server does not validate client certificates; the transport is the plain
// default so the requests are plain HTTP to the httptest server.
func newAgentClient(t *testing.T, srv *httptest.Server) *dscpm.Client {
	t.Helper()
	hc, err := netclient.New(netclient.Options{
		ServerURL:        srv.URL,
		Transport:        http.DefaultTransport.(*http.Transport),
		MaxResponseBytes: 1 << 20,
		ResponseTimeout:  5 * time.Second,
		ConnectTimeout:   5 * time.Second,
		Retry:            netclient.RetryOptions{MaxRetries: 1, BaseBackoff: time.Millisecond, MaxBackoff: time.Millisecond},
	})
	if err != nil {
		t.Fatalf("netclient.New: %v", err)
	}
	return dscpm.New(hc, srv.URL+"/PSDSCPullServer.svc")
}

func thumbprint(t *testing.T, cert *x509.Certificate) string {
	t.Helper()
	sum := sha1.Sum(cert.Raw)
	return strings.ToLower(hex.EncodeToString(sum[:]))
}

// certInfo builds the CertificateInformation the agent sends at registration.
func certInfo(t *testing.T, cert *x509.Certificate) dscpm.CertInfo {
	t.Helper()
	return dscpm.CertInfo{
		Thumbprint:   thumbprint(t, cert),
		Subject:      cert.Subject.CommonName,
		Issuer:       cert.Issuer.CommonName,
		NotBefore:    cert.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:     cert.NotAfter.UTC().Format(time.RFC3339),
		KeyAlgorithm: "RSA",
	}
}

// TestAgentRegistersReportsAndPulls walks the real registration -> GetDscAction
// -> SendReport flow through the agent's dscpm client against the mounted server
// handlers (review F1/F4, WP4 acceptance).
func TestAgentRegistersReportsAndPulls(t *testing.T) {
	srv, db := startServer(t)
	client := newAgentClient(t, srv)
	cert := testutil.GenDSCClientCert(t)

	// 1. Register with the LCM AgentId (never newly generated) and the agent's
	// certificate. It must succeed and return the same AgentId.
	req := dscpm.RegisterRequest{
		AgentInformation: dscpm.AgentInfo{NodeName: e2eNodeName, LCMVersion: "1.0"},
		RegistrationInformation: dscpm.RegistrationInfo{
			RegistrationMessageType: "ConfigurationRepository",
			CertificateInformation:  certInfo(t, cert),
		},
	}
	assigned, err := client.Register(context.Background(), e2eAgentID, req, []byte(e2eRegKey))
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if assigned != e2eAgentID {
		t.Fatalf("assigned AgentId = %q, want %q", assigned, e2eAgentID)
	}

	// 2. GetDscAction for a node that has no bound configuration yet: the server
	// answers OK, never Apply (there is nothing to apply).
	action, _, err := client.GetDscAction(context.Background(), e2eAgentID, nil)
	if err != nil {
		t.Fatalf("GetDscAction: %v", err)
	}
	if action.NodeStatus != "OK" {
		t.Fatalf("NodeStatus = %q, want OK (no bound configuration)", action.NodeStatus)
	}

	// 3. SendReport with the DscAgent marker (review F4). The server must accept
	// it and record the marker so the console can tell the report came from the
	// agent without a schema change.
	rep := dscpm.Report{
		JobId:               e2eJobID,
		OperationType:       "Initial",
		RefreshMode:         "Push",
		Status:              "Success",
		ReportFormatVersion: "2.0",
		StartTime:           "2026-01-01T00:00:00Z",
		EndTime:             "2026-01-01T00:01:00Z",
		RebootRequested:     false,
		Errors:              []string{},
		StatusData:          []string{},
		AdditionalData:      []dscpm.KeyValue{{Key: "DscAgent", Value: "test"}, {Key: "DscAgentEvent", Value: "lcm-to-agent-switch"}},
	}
	if _, err := client.SendReport(context.Background(), e2eAgentID, rep); err != nil {
		t.Fatalf("SendReport: %v", err)
	}

	// The report must have been stored with the DscAgent marker.
	assertReportStored(t, db, rep)
}

func assertReportStored(t *testing.T, db *sql.DB, rep dscpm.Report) {
	t.Helper()
	var additional string
	err := db.QueryRow(`SELECT additional_data FROM reports WHERE job_id = ?`, rep.JobId).Scan(&additional)
	if err != nil {
		t.Fatalf("query stored report: %v", err)
	}
	if !strings.Contains(additional, "DscAgent") {
		t.Fatalf("stored report lacks the DscAgent marker: %s", additional)
	}
	// The report must still deserialise into the server's DscReport schema (the
	// shape the web console reads).
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	var parsed schema.DscReport
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("report does not deserialise into schema.DscReport: %v", err)
	}
	if parsed.JobId != rep.JobId || parsed.Status != rep.Status {
		t.Fatalf("round-tripped report mismatch: %+v", parsed)
	}
}
