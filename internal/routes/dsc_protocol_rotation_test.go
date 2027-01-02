package routes

import (
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// CertificateRotation, MS-DSCPM §3.12: POST Nodes(AgentId='<guid>')/CertificateRotation. The
// request is sent with the current certificate, and describes the new one.

const rotationHeader = "DSC-certificateRotation"

// enableRotation turns the rotation on. The certificates of the tests end in 24 hours, so
// they are inside the default window of 30 days.
func enableRotation(t *testing.T, s *dscServer) {
	t.Helper()
	testutil.MustExec(t, s.db, `UPDATE dsc_settings SET certificate_rotation_enabled = 1 WHERE id = 1`)
}

func certThumbprint(cert *x509.Certificate) string {
	sum := sha1.Sum(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// rotationBody describes a new certificate.
func rotationBody(t *testing.T, thumbprint, notAfter string) []byte {
	t.Helper()
	certificate := map[string]string{"Subject": "CN=new", "Issuer": "CN=new", "NotBefore": "2020-01-01T00:00:00Z", "NotAfter": notAfter}
	if thumbprint != "" {
		certificate["Thumbprint"] = thumbprint
	}
	body, err := json.Marshal(map[string]any{"RotationInformation": map[string]any{"CertificateInformation": certificate}})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

const farNotAfter = "2099-01-01T00:00:00Z"

func (s *dscServer) rotate(t *testing.T, agentID string, cert *x509.Certificate, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	return s.do(t, http.MethodPost, nodePath(agentID)+"/CertificateRotation", cert, body)
}

// assertCertificateWorks checks that the server knows a node by this certificate.
func assertCertificateWorks(t *testing.T, s *dscServer, cert *x509.Certificate) {
	t.Helper()
	assertStatus(t, s.getDscAction(t, dscNodeID, cert, clientStatus{}), http.StatusOK)
}

func TestDSCProtocol_Rotation_HeaderSent(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		cert := registeredNode(t, s)
		enableRotation(t, s)
		for name, rec := range map[string]*httptest.ResponseRecorder{
			"GetDscAction":         s.getDscAction(t, dscNodeID, cert, clientStatus{}),
			"ConfigurationContent": s.getConfiguration(t, dscNodeID, "web01", cert),
			"SendReport":           s.sendReport(t, dscNodeID, cert, dscReport(dscJobID, "AA")),
		} {
			t.Run(name, func(t *testing.T) {
				assertStatus(t, rec, http.StatusOK)
				assertHeader(t, rec, rotationHeader, "True")
			})
		}
	})
}

func TestDSCProtocol_Rotation_HeaderNotSent(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		enableRotation(t, s)
		cert := nodeWithModule(t, s)
		next := testutil.GenDSCClientCert(t)
		again := s.register(t, dscNodeID, "NODE01", cert, "web01")
		assertStatus(t, again, http.StatusOK)
		assertHeader(t, again, rotationHeader, "")
		module := s.do(t, http.MethodGet, webModulePath, cert, nil)
		assertStatus(t, module, http.StatusOK)
		assertHeader(t, module, rotationHeader, "")
		rotation := s.rotate(t, dscNodeID, cert, rotationBody(t, certThumbprint(next), farNotAfter))
		assertStatus(t, rotation, http.StatusCreated)
		assertHeader(t, rotation, rotationHeader, "")

		testutil.MustExec(t, s.db, `UPDATE dsc_settings SET certificate_rotation_enabled = 0 WHERE id = 1`)
		other := otherNode(t, s)
		off := s.getDscAction(t, dscOtherNodeID, other, clientStatus{})
		assertStatus(t, off, http.StatusOK)
		assertHeader(t, off, rotationHeader, "")
	})
}

func TestDSCProtocol_Rotation_OK(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		cert, next := registeredNode(t, s), testutil.GenDSCClientCert(t)
		enableRotation(t, s)
		rec := s.rotate(t, dscNodeID, cert, rotationBody(t, certThumbprint(next), farNotAfter))
		assertStatus(t, rec, http.StatusCreated)
		assertHeader(t, rec, "ProtocolVersion", "2.0")
		if rec.Body.Len() != 0 {
			t.Errorf("body = %q, want none", rec.Body)
		}
		assertStatus(t, s.getDscAction(t, dscNodeID, cert, clientStatus{}), http.StatusForbidden)
		assertCertificateWorks(t, s, next)
	})
}

func TestDSCProtocol_Rotation_NotEnabled(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		cert := registeredNode(t, s)
		body := rotationBody(t, certThumbprint(testutil.GenDSCClientCert(t)), farNotAfter)
		assertStatus(t, s.rotate(t, dscNodeID, cert, body), http.StatusForbidden)
		assertCertificateWorks(t, s, cert)
	})
}

func TestDSCProtocol_Rotation_BadRequest(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		cert := registeredNode(t, s)
		enableRotation(t, s)
		thumbprint := certThumbprint(testutil.GenDSCClientCert(t))
		for _, body := range [][]byte{[]byte(`{}`), rotationBody(t, "", farNotAfter), rotationBody(t, thumbprint, "2021-01-01T00:00:00Z")} {
			assertStatus(t, s.rotate(t, dscNodeID, cert, body), http.StatusBadRequest)
		}
		assertCertificateWorks(t, s, cert)
	})
}

func TestDSCProtocol_Rotation_ThumbprintInUse(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		cert, other := registeredNode(t, s), otherNode(t, s)
		enableRotation(t, s)
		assertStatus(t, s.rotate(t, dscNodeID, cert, rotationBody(t, certThumbprint(other), farNotAfter)), http.StatusConflict)
		assertCertificateWorks(t, s, cert)
	})
}

func TestDSCProtocol_Rotation_WrongCertificate(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		cert, other := registeredNode(t, s), otherNode(t, s)
		enableRotation(t, s)
		body := rotationBody(t, certThumbprint(testutil.GenDSCClientCert(t)), farNotAfter)
		assertStatus(t, s.rotate(t, dscNodeID, other, body), http.StatusForbidden)
		assertCertificateWorks(t, s, cert)
	})
}
