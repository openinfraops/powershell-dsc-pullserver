package routes

import (
	"crypto/sha1"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// RegisterDscAgent, MS-DSCPM §3.9: PUT Nodes(AgentId='<guid>').

const dscRegisterAgentID = "abcdef01-2345-6789-abcd-ef0123456789"

// countAgents returns the number of nodes, whatever their state.
func countAgents(t *testing.T, s *dscServer) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM agents`).Scan(&n); err != nil {
		t.Fatalf("count the nodes: %v", err)
	}
	return n
}

func TestDSCProtocol_Register_OK(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		cert := testutil.GenDSCClientCert(t)
		rec := s.register(t, dscRegisterAgentID, "WEB01", cert, "web01")

		assertStatus(t, rec, http.StatusOK)
		assertHeader(t, rec, "ProtocolVersion", "2.0")
		assertHeader(t, rec, "Content-Type", "application/json")
		// The text itself: decoding it would accept AgentId in another case.
		if got, want := strings.TrimSpace(rec.Body.String()), `{"AgentId":"`+dscRegisterAgentID+`"}`; got != want {
			t.Errorf("body = %s, want %s", got, want)
		}

		var nodeName, thumbprint string
		if err := s.db.QueryRow(`SELECT node_name, certificate_thumbprint FROM agents WHERE agent_id = ?`, dscRegisterAgentID).Scan(&nodeName, &thumbprint); err != nil {
			t.Fatalf("read the node: %v", err)
		}
		if nodeName != "WEB01" {
			t.Errorf("node_name = %q, want WEB01", nodeName)
		}
		sum := sha1.Sum(cert.Raw)
		if want := hex.EncodeToString(sum[:]); thumbprint != want {
			t.Errorf("certificate_thumbprint = %q, want %q", thumbprint, want)
		}
		var configuration string
		if err := s.db.QueryRow(`SELECT configuration_name FROM agent_configurations WHERE agent_id = ?`, dscRegisterAgentID).Scan(&configuration); err != nil {
			t.Fatalf("read the configuration of the node: %v", err)
		}
		if configuration != "web01" {
			t.Errorf("configuration_name = %q, want web01", configuration)
		}
	})
}

func TestDSCProtocol_Register_BadSignature(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		rec := s.registerWithKey(t, "another-key", dscRegisterAgentID, "WEB01", testutil.GenDSCClientCert(t))

		assertStatus(t, rec, http.StatusUnauthorized)
		if n := countAgents(t, s); n != 0 {
			t.Errorf("%d node(s) stored, want none", n)
		}
	})
}

// The specification writes the AgentId of an address in braces (§2.2.3.4).
func TestDSCProtocol_Register_BracedAgentId(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		rec := s.register(t, "{"+strings.ToUpper(dscRegisterAgentID)+"}", "WEB01", testutil.GenDSCClientCert(t))

		assertStatus(t, rec, http.StatusOK)
		// Compared here and not in the query: SQL Server ignores the case.
		var stored string
		if err := s.db.QueryRow(`SELECT agent_id FROM agents`).Scan(&stored); err != nil {
			t.Fatalf("read the node: %v", err)
		}
		if stored != dscRegisterAgentID {
			t.Errorf("agent_id = %q, want %q", stored, dscRegisterAgentID)
		}
	})
}

// A node registers twice when it also has a report server.
func TestDSCProtocol_Register_SameCertificate(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		cert := testutil.GenDSCClientCert(t)
		assertStatus(t, s.register(t, dscRegisterAgentID, "WEB01", cert), http.StatusOK)
		assertStatus(t, s.register(t, dscRegisterAgentID, "WEB01", cert), http.StatusOK)
		if n := countAgents(t, s); n != 1 {
			t.Errorf("%d nodes stored, want 1", n)
		}
	})
}

func TestDSCProtocol_Register_WrongMethod(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			rec := s.do(t, method, nodePath(dscRegisterAgentID), testutil.GenDSCClientCert(t), nil)
			assertStatus(t, rec, http.StatusMethodNotAllowed)
			assertHeader(t, rec, "Allow", http.MethodPut)
		}
	})
}
