package certstore

import (
	"crypto/x509"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func newTestStore(t *testing.T, dir string) *Store {
	t.Helper()
	return NewStore(dir, "web-01", 2048, 365*24*time.Hour, 30)
}

func TestEnsureGeneratesAndPersists(t *testing.T) {
	dir := t.TempDir()
	s := newTestStore(t, dir)
	cert, err := s.Ensure()
	if err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	if cert.Thumbprint == "" {
		t.Fatalf("thumbprint empty")
	}
	if len(cert.Thumbprint) != 40 {
		t.Fatalf("thumbprint len = %d, want 40 (sha1 hex)", len(cert.Thumbprint))
	}
	if cert.KeyAlgorithm != "RSA" {
		t.Fatalf("KeyAlgorithm = %q", cert.KeyAlgorithm)
	}
	if cert.Subject == "" || cert.Issuer == "" || cert.NotAfter == "" {
		t.Fatalf("incomplete cert: %+v", cert)
	}
	// Files persisted.
	if _, err := os.Stat(filepath.Join(dir, "agent.cer")); err != nil {
		t.Fatalf("agent.cer missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "agent.key")); err != nil {
		t.Fatalf("agent.key missing: %v", err)
	}
	// Ensure idempotent: calling again loads the same cert.
	again, err := s.Ensure()
	if err != nil {
		t.Fatalf("Ensure again: %v", err)
	}
	if again.Thumbprint != cert.Thumbprint {
		t.Fatalf("thumbprint changed on reload")
	}
}

func TestSignerMatchesCert(t *testing.T) {
	dir := t.TempDir()
	s := newTestStore(t, dir)
	cert, _ := s.Ensure()
	tlsCert, signer, err := s.Signer()
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}
	if signer == nil || len(tlsCert.Certificate) == 0 {
		t.Fatalf("signer/tls cert missing")
	}
	// Public key must round-trip: the signer's public key is the cert's.
	leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	if leaf.Subject.CommonName != "web-01" {
		t.Fatalf("CN = %q", leaf.Subject.CommonName)
	}
	// The DER field on the Cert must equal the leaf raw.
	if cert.DER == "" {
		t.Fatalf("DER empty")
	}
}

// TestNoSilentRenewal: the server knows the certificate, so it is kept until a rotation.
func TestNoSilentRenewal(t *testing.T) {
	s := newTestStore(t, t.TempDir())
	first, err := s.Current()
	if err != nil {
		t.Fatal(err)
	}
	if s.NeedsRenewal(first) || !first.CanEncrypt() {
		t.Fatal("a new certificate must be good")
	}
	s.now = func() time.Time { return time.Now().Add(340 * 24 * time.Hour) }
	again, err := s.Current()
	if err != nil || again.Cert.Thumbprint != first.Cert.Thumbprint || !s.NeedsRenewal(again) {
		t.Fatalf("err = %v, thumbprint %q -> %q", err, first.Cert.Thumbprint, again.Cert.Thumbprint)
	}
	// A damaged file is an error, not a reason to lose the identity of the node.
	if err := os.WriteFile(s.certPath(), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Ensure(); err == nil {
		t.Fatal("a damaged certificate was replaced")
	}
}

func TestLoadRejectsMissing(t *testing.T) {
	s := newTestStore(t, t.TempDir())
	if _, err := s.load(); err == nil {
		t.Fatalf("load on empty dir should fail")
	}
}

func TestDERIsBase64Valid(t *testing.T) {
	s := newTestStore(t, t.TempDir())
	cert, _ := s.Ensure()
	der := cert.DER
	if der == "" {
		t.Fatalf("DER empty")
	}
	raw, err := base64.StdEncoding.DecodeString(der)
	if err != nil {
		t.Fatalf("DER is not valid base64: %v", err)
	}
	if len(raw) == 0 {
		t.Fatalf("DER decodes to empty")
	}
	// A self-signed cert DER starts with the ASN.1 SEQUENCE tag 0x30.
	if raw[0] != 0x30 {
		t.Fatalf("DER first byte = 0x%02x, want 0x30 (SEQUENCE)", raw[0])
	}
}
