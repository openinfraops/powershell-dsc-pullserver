package routes

import (
	"bytes"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// GetConfiguration, MS-DSCPM §3.6:
// GET Nodes(AgentId='<guid>')/Configurations(ConfigurationName='<name>')/ConfigurationContent.

func (s *dscServer) getConfiguration(t *testing.T, agentID, name string, cert *x509.Certificate) *httptest.ResponseRecorder {
	t.Helper()
	return s.do(t, http.MethodGet, nodePath(agentID)+"/Configurations(ConfigurationName='"+name+"')/ConfigurationContent", cert, nil)
}

// assertFile checks a configuration or a module: the node verifies the body with the headers.
func assertFile(t *testing.T, rec *httptest.ResponseRecorder, want []byte) {
	t.Helper()
	assertStatus(t, rec, http.StatusOK)
	if !bytes.Equal(rec.Body.Bytes(), want) {
		t.Errorf("body = %q, want %q", rec.Body.Bytes(), want)
	}
	assertHeader(t, rec, "Content-Type", "application/octet-stream")
	assertHeader(t, rec, "Checksum", sha256Hex(rec.Body.Bytes()))
	assertHeader(t, rec, "ChecksumAlgorithm", "SHA-256")
	assertHeader(t, rec, "ProtocolVersion", "2.0")
}

// assertNotLeaked checks that a refusal does not contain a file.
func assertNotLeaked(t *testing.T, rec *httptest.ResponseRecorder, secret []byte) {
	t.Helper()
	if bytes.Contains(rec.Body.Bytes(), secret) {
		t.Errorf("the refusal contains the file: %q", rec.Body)
	}
}

func TestDSCProtocol_GetConfiguration_OK(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		cert := registeredNode(t, s)
		rec := s.getConfiguration(t, dscNodeID, "web01", cert)
		assertFile(t, rec, webMOF)
		assertHeader(t, rec, "Content-Length", strconv.Itoa(len(webMOF)))
	})
}

func TestDSCProtocol_GetConfiguration_ExactBytes(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		mof := []byte("\xFF\xFEa\x00\r\x00\n\x00 line\r\nend\x00")
		s.publishMOF(t, "web01", mof)
		cert := testutil.GenDSCClientCert(t)
		assertStatus(t, s.register(t, dscNodeID, "NODE01", cert, "web01"), http.StatusOK)
		assertFile(t, s.getConfiguration(t, dscNodeID, "web01", cert), mof)
	})
}

func TestDSCProtocol_GetConfiguration_NotLinked(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		cert := registeredNode(t, s)
		other := []byte("mof of web02")
		s.publishMOF(t, "web02", other)
		assertStatus(t, s.register(t, dscOtherNodeID, "NODE02", testutil.GenDSCClientCert(t), "web02"), http.StatusOK)

		rec := s.getConfiguration(t, dscNodeID, "web02", cert)
		assertStatus(t, rec, http.StatusNotFound)
		assertNotLeaked(t, rec, other)
	})
}

func TestDSCProtocol_GetConfiguration_Unknown(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		cert := registeredNode(t, s)
		assertStatus(t, s.getConfiguration(t, dscNodeID, "nothing", cert), http.StatusNotFound)
	})
}

func TestDSCProtocol_GetConfiguration_WrongCertificate(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		registeredNode(t, s)
		for _, cert := range []*x509.Certificate{otherNode(t, s), nil} {
			rec := s.getConfiguration(t, dscNodeID, "web01", cert)
			assertStatus(t, rec, http.StatusForbidden)
			assertNotLeaked(t, rec, webMOF)
		}
	})
}
