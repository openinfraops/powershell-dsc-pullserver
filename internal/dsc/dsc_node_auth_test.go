package dsc

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestClientPublicKeyInfo_FromTLSCert verifies that we extract the public key
// (PEM "PUBLIC KEY") and the algorithm of the client cert presented at the TLS.
func TestClientPublicKeyInfo_FromTLSCert(t *testing.T) {
	cert := testutil.GenDSCClientCert(t)

	req := httptest.NewRequest(http.MethodGet, "/PSDSCPullServer.svc/Modules(ModuleName='x')/ModuleContent", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	pemStr, algo := clientPublicKeyInfo(req)
	if !strings.HasPrefix(pemStr, "-----BEGIN PUBLIC KEY-----") {
		t.Fatalf("expected PEM PUBLIC KEY, got %q", pemStr)
	}
	if algo != "ECDSA" {
		t.Fatalf("expected algorithm ECDSA, got %q", algo)
	}
}

func TestClientPublicKeyInfo_NoTLS(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	pemStr, algo := clientPublicKeyInfo(req)
	if pemStr != "" || algo != "" {
		t.Fatalf("expected empty for no TLS, got %q %q", pemStr, algo)
	}
}

// TestParsePublicKeyField_Base64 verifies that a base64 PublicKey field (DER
// SubjectPublicKeyInfo) is re-parsed into PEM + algorithm.
func TestParsePublicKeyField_Base64(t *testing.T) {
	cert := testutil.GenDSCClientCert(t)
	der, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		t.Fatalf("marshal pubkey: %v", err)
	}
	b64 := base64.StdEncoding.EncodeToString(der)

	pemStr, algo := parsePublicKeyField(b64)
	if !strings.HasPrefix(pemStr, "-----BEGIN PUBLIC KEY-----") {
		t.Fatalf("expected PEM PUBLIC KEY, got %q", pemStr)
	}
	if algo != "ECDSA" {
		t.Fatalf("expected algorithm ECDSA, got %q", algo)
	}
}

func TestParsePublicKeyField_EmptyAndGarbage(t *testing.T) {
	if pemStr, algo := parsePublicKeyField(""); pemStr != "" || algo != "" {
		t.Fatalf("expected empty for empty input, got %q %q", pemStr, algo)
	}
	if pemStr, algo := parsePublicKeyField("not-base64-not-der!!!"); pemStr != "" || algo != "" {
		t.Fatalf("expected empty for garbage input, got %q %q", pemStr, algo)
	}
}

// TestParsePublicKeyField_WithOIDSuffix reproduces exactly the real format sent
// by the Windows LCM: "<base64-DER>;<algorithm-OID>". The base64 part (before the
// ';') must be isolated, otherwise decoding fails because of the ';' and the '.'s
// in the OID, and the key is never stored.
func TestParsePublicKeyField_WithOIDSuffix(t *testing.T) {
	// Real observed value (node 946D6360-...), rsaEncryption OID.
	const val = "MIIBCgKCAQEAwo+Papxmur7NtZ5FNgwHgGl14O7Z7n/V50VaIY+u62sHp12xIKTppuCoICoMTqsaKwu+ilPMfObbuM1oviXiJ3mc1rpvTMcXiF4E1EmDJchI3poPzTv7WhdAqvcP2Dz1XCeBb3TfAofKNW4EGbWrbMB2s/KDP+V64AkaeIKZtQHkp81p8cg74N6gIebLnokHK+8XrtD7stvgE2G+AeIIKjRnqyJCyKl0lbDnSrkDqLnoDNdpHEsFOnrMaUNWEh6PS9Pm0S8WDUsqV7bwbNjSaFCcmxecxNpscDkRivUG2SkVMZyu/SqLJVwaPWDERAsUbcGSnvoLM03lrjcdiIQz5QIDAQAB;1.2.840.113549.1.1.1"
	pemStr, algo := parsePublicKeyField(val)
	if !strings.HasPrefix(pemStr, "-----BEGIN PUBLIC KEY-----") {
		t.Fatalf("expected PEM PUBLIC KEY, got %q", pemStr)
	}
	if algo != "RSA" {
		t.Fatalf("expected algorithm RSA, got %q", algo)
	}
}

func TestPublicKeyAlgorithm_RSA(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	if algo := publicKeyAlgorithm(&priv.PublicKey); algo != "RSA" {
		t.Fatalf("expected RSA, got %q", algo)
	}
}

// TestClientCertInfo_FromTLSCert verifies that we derive the full identity of the
// client cert presented at the TLS (thumbprint == sha1(raw), subject, issuer,
// NotBefore, NotAfter). This is the source of truth that guarantees
// certificate_thumbprint == sha1(certificate_der) == certificate_public_key.
func TestClientCertInfo_FromTLSCert(t *testing.T) {
	cert := testutil.GenDSCClientCert(t)
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	thumb, subject, issuer, nb, na := clientCertInfo(req)
	if thumb != thumbprintOf(t, cert) {
		t.Fatalf("expected thumbprint %q, got %q", thumbprintOf(t, cert), thumb)
	}
	if subject == "" || issuer == "" || nb == "" || na == "" {
		t.Fatalf("expected non-empty identity, got subject=%q issuer=%q nb=%q na=%q", subject, issuer, nb, na)
	}
}

func TestClientCertInfo_NoTLS(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	thumb, subject, issuer, nb, na := clientCertInfo(req)
	if thumb != "" || subject != "" || issuer != "" || nb != "" || na != "" {
		t.Fatalf("expected all empty for no TLS, got %q/%q/%q/%q/%q", thumb, subject, issuer, nb, na)
	}
}

// TestRefreshAgentCertificateDER_UpdatesStale verifies that the DER is
// resynchronized with the presented cert (post-rotation behavior, cf. F2).
func TestRefreshAgentCertificateDER_UpdatesStale(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	if _, err := database.Exec(`ALTER TABLE agents ADD COLUMN certificate_der TEXT`); err != nil {
		t.Fatalf("add certificate_der column: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, certificate_thumbprint) VALUES (?, ?, ?)`, "agent-1", "node-1", "thumb"); err != nil {
		t.Fatalf("seed agent: %v", err)
	}

	refreshAgentCertificateDER(database, "agent-1", "NEWDER")
	var der string
	if err := database.QueryRow(`SELECT certificate_der FROM agents WHERE agent_id = ?`, "agent-1").Scan(&der); err != nil {
		t.Fatalf("query der: %v", err)
	}
	if der != "NEWDER" {
		t.Fatalf("expected DER 'NEWDER', got %q", der)
	}
}

// TestRefreshAgentCertificateDER_NoWriteWhenSame verifies that no write happens
// if the stored DER already equals the presented cert's (no write per request).
func TestRefreshAgentCertificateDER_NoWriteWhenSame(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	if _, err := database.Exec(`ALTER TABLE agents ADD COLUMN certificate_der TEXT`); err != nil {
		t.Fatalf("add certificate_der column: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, certificate_thumbprint, certificate_der) VALUES (?, ?, ?, ?)`, "agent-1", "node-1", "thumb", "SAME"); err != nil {
		t.Fatalf("seed agent: %v", err)
	}

	refreshAgentCertificateDER(database, "agent-1", "SAME")
	var der string
	if err := database.QueryRow(`SELECT certificate_der FROM agents WHERE agent_id = ?`, "agent-1").Scan(&der); err != nil {
		t.Fatalf("query der: %v", err)
	}
	if der != "SAME" {
		t.Fatalf("expected DER unchanged 'SAME', got %q", der)
	}
}

// TestRefreshAgentCertificateDER_MissingColumnIgnored verifies that a schema
// without the certificate_der column (older DB) is ignored without panicking.
func TestRefreshAgentCertificateDER_MissingColumnIgnored(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name) VALUES (?, ?)`, "agent-1", "node-1"); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	refreshAgentCertificateDER(database, "agent-1", "DER") // must not panic
}

// TestVerifyNodeCertBinding_RefreshesStaleDER verifies the F2 trigger: after a
// rotation, the node presents its new cert whose thumbprint ==
// certificate_thumbprint; the binding succeeds and the DER is resynchronized.
func TestVerifyNodeCertBinding_RefreshesStaleDER(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	if _, err := database.Exec(`ALTER TABLE agents ADD COLUMN certificate_der TEXT`); err != nil {
		t.Fatalf("add certificate_der column: %v", err)
	}
	testutil.InjectShared(t, database, true)

	cert := testutil.GenDSCClientCert(t)
	thumb := thumbprintOf(t, cert)
	const agentID = "agent-1"
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, certificate_thumbprint, certificate_der) VALUES (?, ?, ?, ?)`,
		agentID, "node-1", thumb, ""); err != nil {
		t.Fatalf("seed agent: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	ok, cause := verifyNodeCertBinding(req, database, agentID)
	if !ok {
		t.Fatalf("expected binding ok, got cause=%q", cause)
	}
	var der string
	if err := database.QueryRow(`SELECT certificate_der FROM agents WHERE agent_id = ?`, agentID).Scan(&der); err != nil {
		t.Fatalf("query der: %v", err)
	}
	if der != clientCertificateDER(req) {
		t.Fatalf("expected DER refreshed to presented cert, got %q", der)
	}
}
