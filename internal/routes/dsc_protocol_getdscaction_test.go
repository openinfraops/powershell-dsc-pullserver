package routes

import (
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// GetDscAction, MS-DSCPM §3.8: POST Nodes(AgentId='<guid>')/GetDscAction.

const (
	dscNodeID      = "20000000-0000-0000-0000-000000000001"
	dscOtherNodeID = "20000000-0000-0000-0000-000000000002"
)

// webMOF is the MOF of web01 in the tests of the protocol.
var webMOF = []byte("mof of web01")

// registeredNode publishes web01, registers a node linked to it, and returns the
// certificate of the node.
func registeredNode(t *testing.T, s *dscServer) *x509.Certificate {
	t.Helper()
	s.publishMOF(t, "web01", webMOF)
	cert := testutil.GenDSCClientCert(t)
	assertStatus(t, s.register(t, dscNodeID, "NODE01", cert, "web01"), http.StatusOK)
	return cert
}

// otherNode registers a second node and returns its certificate.
func otherNode(t *testing.T, s *dscServer) *x509.Certificate {
	t.Helper()
	cert := testutil.GenDSCClientCert(t)
	assertStatus(t, s.register(t, dscOtherNodeID, "NODE02", cert), http.StatusOK)
	return cert
}

// clientStatus is what a node says of one of its configurations.
type clientStatus struct {
	ConfigurationName string
	Checksum          string
	ChecksumAlgorithm string
}

// getDscAction sends the request of a node with the state of its configurations.
func (s *dscServer) getDscAction(t *testing.T, agentID string, cert *x509.Certificate, status ...clientStatus) *httptest.ResponseRecorder {
	t.Helper()
	for i := range status {
		status[i].ChecksumAlgorithm = "SHA-256"
	}
	body, err := json.Marshal(map[string]any{"ClientStatus": status})
	if err != nil {
		t.Fatal(err)
	}
	return s.do(t, http.MethodPost, nodePath(agentID)+"/GetDscAction", cert, body)
}

// assertAction checks a 200 of GetDscAction: headers, status of the node, and details.
func assertAction(t *testing.T, rec *httptest.ResponseRecorder, status string, details ...schema.DscActionDetail) {
	t.Helper()
	assertStatus(t, rec, http.StatusOK)
	assertHeader(t, rec, "ProtocolVersion", "2.0")
	assertHeader(t, rec, "Content-Type", "application/json")
	var got schema.DscActionResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("read %q: %v", rec.Body, err)
	}
	if got.NodeStatus != status {
		t.Errorf("NodeStatus = %q, want %q", got.NodeStatus, status)
	}
	if !reflect.DeepEqual(got.Details, details) {
		t.Errorf("Details = %+v, want %+v", got.Details, details)
	}
}

func action(configuration, status string) schema.DscActionDetail {
	return schema.DscActionDetail{ConfigurationName: configuration, Status: status}
}

func TestDSCProtocol_GetDscAction_FirstPull(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		cert := registeredNode(t, s)
		rec := s.getDscAction(t, dscNodeID, cert, clientStatus{})
		assertAction(t, rec, "GetConfiguration", action("web01", "GetConfiguration"))
		// Go ignores the case of the names when it reads JSON, a node may not.
		for _, name := range []string{`"NodeStatus"`, `"Details"`, `"ConfigurationName"`, `"Status"`} {
			if !strings.Contains(rec.Body.String(), name) {
				t.Errorf("body = %s, want the name %s", rec.Body, name)
			}
		}
	})
}

func TestDSCProtocol_GetDscAction_UpToDate(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		cert := registeredNode(t, s)
		for _, checksum := range []string{sha256Hex(webMOF), strings.ToLower(sha256Hex(webMOF))} {
			rec := s.getDscAction(t, dscNodeID, cert, clientStatus{ConfigurationName: "web01", Checksum: checksum})
			assertAction(t, rec, "OK", action("web01", "OK"))
		}
	})
}

func TestDSCProtocol_GetDscAction_Outdated(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		cert := registeredNode(t, s)
		rec := s.getDscAction(t, dscNodeID, cert, clientStatus{ConfigurationName: "web01", Checksum: sha256Hex([]byte("former mof"))})
		assertAction(t, rec, "GetConfiguration", action("web01", "GetConfiguration"))
	})
}

func TestDSCProtocol_GetDscAction_TwoConfigurations(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		s.publishMOF(t, "web01", webMOF)
		s.publishMOF(t, "web02", []byte("mof of web02"))
		cert := testutil.GenDSCClientCert(t)
		assertStatus(t, s.register(t, dscNodeID, "NODE01", cert, "web01", "web02"), http.StatusOK)

		rec := s.getDscAction(t, dscNodeID, cert,
			clientStatus{ConfigurationName: "web01", Checksum: sha256Hex(webMOF)},
			clientStatus{ConfigurationName: "web02", Checksum: sha256Hex([]byte("former mof"))})
		assertAction(t, rec, "GetConfiguration", action("web01", "OK"), action("web02", "GetConfiguration"))
	})
}

func TestDSCProtocol_GetDscAction_WrongCertificate(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		registeredNode(t, s)
		for _, cert := range []*x509.Certificate{otherNode(t, s), nil} {
			assertStatus(t, s.getDscAction(t, dscNodeID, cert, clientStatus{}), http.StatusForbidden)
		}
	})
}

func TestDSCProtocol_GetDscAction_UnknownNode(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		cert := registeredNode(t, s)
		assertStatus(t, s.getDscAction(t, "20000000-0000-0000-0000-0000000000ff", cert, clientStatus{}), http.StatusForbidden)
	})
}
