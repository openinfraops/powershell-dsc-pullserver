package dsc

import (
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// TestMaybeSetCertificateRotationHeader_ForceFlag verifies that the
// force_cert_rotation flag emits the header even when global activation is off
// and the certificate is outside the window (admin "ASAP" request).
func TestMaybeSetCertificateRotationHeader_ForceFlag(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	if err := testutil.SetupDscSettingsDB(database, false); err != nil {
		t.Fatal(err)
	}
	testutil.InjectShared(t, database, false)

	const agentID = "09b8df8d-2a1e-11ee-84b4-005056b8d6be"
	far := time.Now().UTC().Add(365 * 24 * time.Hour).Format("2006-01-02T15:04:05Z")
	if _, err := database.Exec(`INSERT INTO agents (agent_id, certificate_notafter, force_cert_rotation) VALUES (?, ?, 1)`, agentID, far); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	maybeSetCertificateRotationHeader(rec, database, agentID)
	if got := rec.Header().Get("DSC-certificateRotation"); got != "True" {
		t.Fatalf("expected DSC-certificateRotation: True when force flag set, got %q", got)
	}
}

// TestMaybeSetCertificateRotationHeader_DisabledWithoutForce verifies that
// without the force_cert_rotation flag, a globally disabled server does not emit
// the header even if the certificate is within the renewal window.
func TestMaybeSetCertificateRotationHeader_DisabledWithoutForce(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	if err := testutil.SetupDscSettingsDB(database, false); err != nil {
		t.Fatal(err)
	}
	testutil.InjectShared(t, database, false)

	const agentID = "09b8df8d-2a1e-11ee-84b4-005056b8d6be"
	near := time.Now().UTC().Add(5 * 24 * time.Hour).Format("2006-01-02T15:04:05Z")
	if _, err := database.Exec(`INSERT INTO agents (agent_id, certificate_notafter, force_cert_rotation) VALUES (?, ?, 0)`, agentID, near); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	maybeSetCertificateRotationHeader(rec, database, agentID)
	if got := rec.Header().Get("DSC-certificateRotation"); got != "" {
		t.Fatalf("expected no DSC-certificateRotation header when disabled & not forced, got %q", got)
	}
}

// TestCertificateRotationHandler_ForceFlagAcceptsWhenDisabled verifies that a
// rotation explicitly requested by an admin (force_cert_rotation=1) is accepted
// even if the global activation in the DB is off.
func TestCertificateRotationHandler_ForceFlagAcceptsWhenDisabled(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	if err := testutil.SetupDscSettingsDB(database, false); err != nil {
		t.Fatal(err)
	}
	testutil.InjectShared(t, database, true)

	cert := testutil.GenDSCClientCert(t)
	sum := sha1.Sum(cert.Raw)
	oldThumb := strings.ToLower(hex.EncodeToString(sum[:]))
	const agentID = "09b8df8d-2a1e-11ee-84b4-005056b8d6be"
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state, force_cert_rotation) VALUES (?, ?, ?, ?, 1)`,
		agentID, "NODE", oldThumb, "compliant"); err != nil {
		t.Fatal(err)
	}

	const newThumb = "aabbccddeeff00112233445566778899aabbccdd"
	body := fmt.Sprintf(`{"RotationInformation":{"CertificateInformation":{"Thumbprint":"%s","Subject":"NewSubj","Issuer":"NewIssuer","NotBefore":"2026-01-01T00:00:00Z","NotAfter":"2031-01-01T00:00:00Z"}}}`, newThumb)
	req := httptest.NewRequest(http.MethodPost, "/PSDSCPullServer.svc/Nodes(AgentId='"+agentID+"')/CertificateRotation", strings.NewReader(body))
	req.SetPathValue("node", "Nodes(AgentId='"+agentID+"')")
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	rec := httptest.NewRecorder()
	CertificateRotationHandler(store.NewNodeStore(database, ""), rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 when force-flagged even if disabled, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	if got := testutil.ForceFlag(t, database, agentID); got != 0 {
		t.Fatalf("expected force_cert_rotation cleared after rotation, got %d", got)
	}
}
