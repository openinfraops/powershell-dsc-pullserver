package dsc

import (
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// setupSoftDeleteTestDB wires an in-memory SQLite DB with the full production
// schema (including agents and security_notifications), and installs an
// AppConfig whose client certificate validation mode is controlled by the caller.
func setupSoftDeleteTestDB(t *testing.T, enableCertValidation bool) *sql.DB {
	t.Helper()
	database := testutil.SetupMigratedDB(t)
	testutil.InjectShared(t, database, enableCertValidation)
	config.Current.Database.Driver = "sqlite"
	return database
}

// seedAgentWithThumb inserts an agent row with the given thumbprint and, when
// deletedAt is valid, with deleted_at set (a soft-deleted/trashed agent).
func seedAgentWithThumb(t *testing.T, database *sql.DB, agentID, thumbprint string, deletedAt sql.NullString) {
	t.Helper()
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state, deleted_at) VALUES (?, ?, ?, 'OK', ?)`,
		agentID, "NODE", thumbprint, deletedAt); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
}

// nodeCertRequest builds a SendReport-like request carrying the given client
// certificate as the TLS peer certificate.
func nodeCertRequest(t *testing.T, agentID string, cert *x509.Certificate) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/PSDSCPullServer.svc/Nodes(AgentId='"+agentID+"')/SendReport", strings.NewReader(`{}`))
	req.SetPathValue("node", "Nodes(AgentId='"+agentID+"')")
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	return req
}

func certThumbprint(cert *x509.Certificate) string {
	sum := sha1.Sum(cert.Raw)
	return strings.ToLower(hex.EncodeToString(sum[:]))
}

func countSoftDeleteNotifications(t *testing.T, database *sql.DB, agentID string) int {
	t.Helper()
	var n int
	if err := database.QueryRow(`SELECT COUNT(*) FROM security_notifications WHERE action = 'agent.deleted.communication' AND target = ?`, agentID).Scan(&n); err != nil {
		t.Fatalf("count notifications: %v", err)
	}
	return n
}

// TestVerifyNodeCertBinding_SoftDeletedRejectedAndNotified verifies that a
// soft-deleted agent whose certificate still matches is rejected before any
// report is processed, and that a security notification is raised so the
// operator is told the trashed node is still trying to communicate.
func TestVerifyNodeCertBinding_SoftDeletedRejectedAndNotified(t *testing.T) {
	database := setupSoftDeleteTestDB(t, true)
	cert := testutil.GenDSCClientCert(t)
	const agentID = "SOFT-DELETED-1"
	seedAgentWithThumb(t, database, agentID, certThumbprint(cert), sql.NullString{String: "2026-12-01T00:00:00Z", Valid: true})

	ok, cause := verifyNodeCertBinding(nodeCertRequest(t, agentID, cert), database, agentID)
	if ok {
		t.Fatalf("expected a soft-deleted agent to be rejected")
	}
	if cause != "agent is soft-deleted" {
		t.Fatalf("expected cause %q, got %q", "agent is soft-deleted", cause)
	}
	if n := countSoftDeleteNotifications(t, database, agentID); n != 1 {
		t.Fatalf("expected 1 security notification, got %d", n)
	}
}

// TestVerifyNodeCertBinding_SoftDeletedRejectedEvenWhenCertDisabled verifies the
// lifecycle revocation also applies when client-certificate validation is
// disabled (the deployment opted out of mTLS identity, but a trashed node must
// still be unable to submit reports).
func TestVerifyNodeCertBinding_SoftDeletedRejectedEvenWhenCertDisabled(t *testing.T) {
	database := setupSoftDeleteTestDB(t, false)
	cert := testutil.GenDSCClientCert(t)
	const agentID = "SOFT-DELETED-2"
	seedAgentWithThumb(t, database, agentID, certThumbprint(cert), sql.NullString{String: "2026-12-01T00:00:00Z", Valid: true})

	ok, cause := verifyNodeCertBinding(nodeCertRequest(t, agentID, cert), database, agentID)
	if ok {
		t.Fatalf("expected a soft-deleted agent to be rejected even with cert validation disabled")
	}
	if cause != "agent is soft-deleted" {
		t.Fatalf("expected cause %q, got %q", "agent is soft-deleted", cause)
	}
	if n := countSoftDeleteNotifications(t, database, agentID); n != 1 {
		t.Fatalf("expected 1 security notification, got %d", n)
	}
}

// TestVerifyNodeCertBinding_RepeatedContactBumpsNotification verifies the
// notification is deduplicated: several attempts by the same trashed node bump
// occurrence_count rather than creating many rows.
func TestVerifyNodeCertBinding_RepeatedContactBumpsNotification(t *testing.T) {
	database := setupSoftDeleteTestDB(t, true)
	cert := testutil.GenDSCClientCert(t)
	const agentID = "SOFT-DELETED-3"
	seedAgentWithThumb(t, database, agentID, certThumbprint(cert), sql.NullString{String: "2026-12-01T00:00:00Z", Valid: true})

	for i := 0; i < 3; i++ {
		if ok, _ := verifyNodeCertBinding(nodeCertRequest(t, agentID, cert), database, agentID); ok {
			t.Fatalf("expected rejection on attempt %d", i)
		}
	}
	var occurrences int
	if err := database.QueryRow(`SELECT occurrence_count FROM security_notifications WHERE action = 'agent.deleted.communication' AND target = ?`, agentID).Scan(&occurrences); err != nil {
		t.Fatalf("query occurrence_count: %v", err)
	}
	if occurrences != 3 {
		t.Fatalf("expected occurrence_count 3, got %d", occurrences)
	}
}

// TestVerifyNodeCertBinding_ActiveAgentAccepted verifies that an active (not
// soft-deleted) agent with a valid certificate is still accepted, so the change
// does not regress legitimate report submissions.
func TestVerifyNodeCertBinding_ActiveAgentAccepted(t *testing.T) {
	database := setupSoftDeleteTestDB(t, true)
	cert := testutil.GenDSCClientCert(t)
	const agentID = "ACTIVE-1"
	seedAgentWithThumb(t, database, agentID, certThumbprint(cert), sql.NullString{})

	ok, cause := verifyNodeCertBinding(nodeCertRequest(t, agentID, cert), database, agentID)
	if !ok {
		t.Fatalf("expected an active agent to be accepted, got cause %q", cause)
	}
	if n := countSoftDeleteNotifications(t, database, agentID); n != 0 {
		t.Fatalf("expected 0 security notifications for an active agent, got %d", n)
	}
}

// TestVerifyNodeCertBinding_UnreadableStateRefused verifies that a node is refused
// when the server cannot read whether it is in the trash, whatever the certificate
// mode.
func TestVerifyNodeCertBinding_UnreadableStateRefused(t *testing.T) {
	for _, certValidation := range []bool{false, true} {
		database := setupSoftDeleteTestDB(t, certValidation)
		cert := testutil.GenDSCClientCert(t)
		const agentID = "UNREADABLE-1"
		seedAgentWithThumb(t, database, agentID, certThumbprint(cert), sql.NullString{})
		database.Close()
		if ok, _ := verifyNodeCertBinding(nodeCertRequest(t, agentID, cert), database, agentID); ok {
			t.Errorf("cert validation=%v: a node of unknown state was accepted", certValidation)
		}
	}
}
