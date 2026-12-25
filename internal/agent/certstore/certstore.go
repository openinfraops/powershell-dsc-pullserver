// Package certstore creates/finds the agent certificate (RSA) and provides a
// crypto.Signer for mTLS.
//
// The identity the agent uses is the certificate that the LCM can also use to
// decrypt credentials (brief section 5). On a production Windows node that is a
// certificate in `LocalMachine\My` with a non-exportable legacy-CSP key and the
// Document Encryption + Client Authentication EKUs, created by
// `new-agent-certificate.ps1`.
//
// This package currently ships the PORTABLE software store (`Store`), which
// generates an RSA key in Go and writes a PKCS#8 PEM key next to the config. It
// is the dev/test identity and the fallback, NOT the production Windows store.
// The Windows-store (LocalMachine\My) implementation and the CAPI-backed
// crypto.Signer are deliberately NOT enabled here: the exact key provider,
// non-exportable flag interpretation and EKU handling are gated on the Windows
// spike (brief section 5, review S1) and cannot be validated without a Windows
// node. See doc/agent/STATUS.md and VERIFY.md.
package certstore

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Cert describes the agent certificate identity (used both for mTLS and for the
// CertificateInformation sent at registration/rotation).
type Cert struct {
	// Thumbprint is the lowercase hex SHA-1 of the certificate DER.
	Thumbprint string
	// Subject is the certificate subject (RFC 2253 form, e.g. CN=hostname).
	Subject string
	// Issuer is the certificate issuer.
	Issuer string
	// NotBefore / NotAfter are UTC RFC3339 strings.
	NotBefore string
	NotAfter  string
	// PublicKey is the base64 DER of the public key, as the LCM sends it.
	PublicKey string
	// KeyAlgorithm is "RSA".
	KeyAlgorithm string
	// DER is the full certificate DER (base64) used by the server for credential
	// encryption.
	DER string
}

// Store creates, finds and rotates the agent certificate. This is the portable,
// software-key implementation used for development, tests and as a fallback. On
// a production Windows node the identity MUST be the non-exportable
// LocalMachine\My certificate (see the package comment and review S1); that
// implementation is gated on the Windows spike and is not enabled here.
type Store struct {
	dir       string
	hostname  string
	keyBits   int
	lifetime  time.Duration
	renewDays int
	now       func() time.Time
}

// NewStore returns a certificate store rooted at dir. hostname is the CN. The
// certificate is valid for lifetime and renewed when it expires within
// renewDays. now defaults to time.Now.
func NewStore(dir, hostname string, keyBits int, lifetime time.Duration, renewDays int) *Store {
	return &Store{
		dir:       dir,
		hostname:  hostname,
		keyBits:   keyBits,
		lifetime:  lifetime,
		renewDays: renewDays,
		now:       time.Now,
	}
}

// certPath / keyPath are the persistence locations.
func (s *Store) certPath() string { return filepath.Join(s.dir, "agent.cer") }
func (s *Store) keyPath() string  { return filepath.Join(s.dir, "agent.key") }

// Ensure returns the current certificate, generating a fresh self-signed one
// and persisting it when none exists or when the existing one is within the
// renewal window (or already expired).
func (s *Store) Ensure() (Cert, error) {
	cert, err := s.load()
	if err == nil && !s.needsRenewal(&cert) {
		return cert, nil
	}
	return s.generate()
}

// needsRenewal reports whether the loaded certificate should be replaced.
func (s *Store) needsRenewal(cert *Cert) bool {
	notAfter, err := time.Parse(time.RFC3339, cert.NotAfter)
	if err != nil {
		// Unreadable date: cannot trust it, renew.
		return true
	}
	if s.renewDays <= 0 {
		return false
	}
	return !notAfter.After(s.now().Add(time.Duration(s.renewDays) * 24 * time.Hour))
}

// load reads the persisted certificate and key (PEM). It returns an error when
// either file is missing or unparsable.
func (s *Store) load() (Cert, error) {
	certPEM, err := os.ReadFile(s.certPath())
	if err != nil {
		return Cert{}, err
	}
	if _, err := os.ReadFile(s.keyPath()); err != nil {
		return Cert{}, err
	}
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return Cert{}, fmt.Errorf("certstore: no CERTIFICATE block in %s", s.certPath())
	}
	pub, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return Cert{}, err
	}
	return fromX509(pub), nil
}

// generate creates a self-signed RSA certificate, writes cert+key as PEM and
// returns the Cert. The private key is kept in memory and handed to Signer for
// mTLS; it is persisted (0600) so the service can restart with the same identity.
func (s *Store) generate() (Cert, error) {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return Cert{}, fmt.Errorf("certstore: create dir: %w", err)
	}
	priv, err := rsa.GenerateKey(rand.Reader, s.keyBits)
	if err != nil {
		return Cert{}, fmt.Errorf("certstore: generate key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return Cert{}, fmt.Errorf("certstore: serial: %w", err)
	}
	now := s.now().UTC()
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: s.hostname},
		NotBefore:             now.Add(-15 * time.Minute),
		NotAfter:              now.Add(s.lifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return Cert{}, fmt.Errorf("certstore: create certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return Cert{}, fmt.Errorf("certstore: parse certificate: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return Cert{}, fmt.Errorf("certstore: marshal key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(s.certPath(), certPEM, 0o600); err != nil {
		return Cert{}, fmt.Errorf("certstore: write cert: %w", err)
	}
	if err := os.WriteFile(s.keyPath(), keyPEM, 0o600); err != nil {
		return Cert{}, fmt.Errorf("certstore: write key: %w", err)
	}
	return fromX509(cert), nil
}

// fromX509 maps a parsed certificate to the Cert wire type.
func fromX509(cert *x509.Certificate) Cert {
	thumb := sha1.Sum(cert.Raw)
	return Cert{
		Thumbprint:   strings.ToLower(hex.EncodeToString(thumb[:])),
		Subject:      cert.Subject.String(),
		Issuer:       cert.Issuer.String(),
		NotBefore:    cert.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:     cert.NotAfter.UTC().Format(time.RFC3339),
		PublicKey:    publicKeyB64(cert.PublicKey),
		KeyAlgorithm: "RSA",
		DER:          base64Std(cert.Raw),
	}
}

// publicKeyB64 base64-encodes the DER of a public key.
func publicKeyB64(pub crypto.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	return base64Std(der)
}

// Signer returns a crypto.Signer and its tls.Certificate for mTLS (implements
// netclient.ClientCertProvider). It loads the persisted key, generating a fresh
// pair if needed.
func (s *Store) Signer() (tls.Certificate, crypto.Signer, error) {
	if _, err := s.Ensure(); err != nil {
		return tls.Certificate{}, nil, err
	}
	keyPEM, err := os.ReadFile(s.keyPath())
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("certstore: read key: %w", err)
	}
	certPEM, err := os.ReadFile(s.certPath())
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("certstore: read cert: %w", err)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return tls.Certificate{}, nil, fmt.Errorf("certstore: invalid key PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("certstore: parse key: %w", err)
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return tls.Certificate{}, nil, fmt.Errorf("certstore: key is not a signer")
	}
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("certstore: tls key pair: %w", err)
	}
	return tlsCert, signer, nil
}

func base64Std(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

// Remove deletes the on-disk certificate and private key (the agent's identity).
// It is used by `dsc-agent uninstall --remove-cert`. It is best-effort: a
// missing file is not an error, so removing an already-removed identity is a
// no-op. On Windows the certificate is a store entry (S1); removing the store
// entry is gated on the spike and recorded as a VERIFY item.
func (s *Store) Remove() error {
	for _, p := range []string{s.certPath(), s.keyPath()} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("certstore: remove %s: %w", p, err)
		}
	}
	return nil
}
