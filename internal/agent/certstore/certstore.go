// Package certstore creates/finds the agent certificate (RSA) and provides a
// crypto.Signer for mTLS.
//
// The node has one certificate (the server knows only one). It is generated here and
// kept with its key as PEM files in the protected directory of the agent: they serve
// mTLS and the signature of the applied configurations. "dsc-agent cert install" puts
// the same certificate and key in LocalMachine\My, where the LCM needs them to decrypt
// the credentials of a MOF.
package certstore

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// docEncryption is the Document Encryption usage, that DSC requires.
var docEncryption = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 80, 1}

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

// Store creates and finds the agent certificate (see the package comment).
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
	id, err := s.New()
	if err != nil {
		return Cert{}, err
	}
	return id.Cert, s.Save(id)
}

// Identity is a certificate with its private key.
type Identity struct {
	Cert Cert
	key  *rsa.PrivateKey
	x509 *x509.Certificate
}

// CanEncrypt reports whether the server can encrypt credentials with the certificate:
// it wants the Document Encryption usage, that older agents did not ask for.
func (id Identity) CanEncrypt() bool {
	return slices.ContainsFunc(id.x509.UnknownExtKeyUsage, docEncryption.Equal)
}

// Serial returns the serial number, by which an encrypted credential names its reader.
func (id Identity) Serial() *big.Int { return id.x509.SerialNumber }

// WindowsImport returns the JSON that agent-certificate.ps1 reads: the certificate and
// the RSA parameters of .NET, which have fixed lengths. It holds the private key.
func (id Identity) WindowsImport() ([]byte, error) {
	if len(id.key.Primes) != 2 {
		return nil, fmt.Errorf("certstore: the key has %d primes, want 2", len(id.key.Primes))
	}
	id.key.Precompute()
	size := (id.key.N.BitLen() + 7) / 8
	fixed := func(n *big.Int, length int) string { return base64Std(n.FillBytes(make([]byte, length))) }
	half := (size + 1) / 2
	return json.Marshal(map[string]string{
		"Certificate": id.Cert.DER,
		"Modulus":     fixed(id.key.N, size),
		"Exponent":    base64Std(big.NewInt(int64(id.key.E)).Bytes()),
		"D":           fixed(id.key.D, size),
		"P":           fixed(id.key.Primes[0], half),
		"Q":           fixed(id.key.Primes[1], half),
		"DP":          fixed(id.key.Precomputed.Dp, half),
		"DQ":          fixed(id.key.Precomputed.Dq, half),
		"InverseQ":    fixed(id.key.Precomputed.Qinv, half),
	})
}

// Current returns the certificate and the key in use, after Ensure.
func (s *Store) Current() (Identity, error) {
	tlsCert, signer, err := s.Signer()
	if err != nil {
		return Identity{}, err
	}
	key, ok := signer.(*rsa.PrivateKey)
	if !ok {
		return Identity{}, fmt.Errorf("certstore: the key is not an RSA key")
	}
	cert, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		return Identity{}, fmt.Errorf("certstore: parse certificate: %w", err)
	}
	return Identity{Cert: fromX509(cert), key: key, x509: cert}, nil
}

// New makes a certificate and a key without writing them.
func (s *Store) New() (Identity, error) {
	priv, err := rsa.GenerateKey(rand.Reader, s.keyBits)
	if err != nil {
		return Identity{}, fmt.Errorf("certstore: generate key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return Identity{}, fmt.Errorf("certstore: serial: %w", err)
	}
	now := s.now().UTC()
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: s.hostname},
		NotBefore:             now.Add(-15 * time.Minute),
		NotAfter:              now.Add(s.lifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{docEncryption},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return Identity{}, fmt.Errorf("certstore: create certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return Identity{}, fmt.Errorf("certstore: parse certificate: %w", err)
	}

	return Identity{Cert: fromX509(cert), key: priv, x509: cert}, nil
}

// Save makes id the certificate of the agent.
func (s *Store) Save(id Identity) error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return fmt.Errorf("certstore: create dir: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: id.x509.Raw})
	keyDER, err := x509.MarshalPKCS8PrivateKey(id.key)
	if err != nil {
		return fmt.Errorf("certstore: marshal key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(s.certPath(), certPEM, 0o600); err != nil {
		return fmt.Errorf("certstore: write cert: %w", err)
	}
	if err := os.WriteFile(s.keyPath(), keyPEM, 0o600); err != nil {
		return fmt.Errorf("certstore: write key: %w", err)
	}
	return nil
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
// It is used by `dsc-agent uninstall --remove-cert`. A missing file is not an error.
// The copy in the Windows store is removed by the caller.
func (s *Store) Remove() error {
	for _, p := range []string{s.certPath(), s.keyPath()} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("certstore: remove %s: %w", p, err)
		}
	}
	return nil
}
