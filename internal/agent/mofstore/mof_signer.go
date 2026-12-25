package mofstore

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/names"
)

// signaturePrefix names the format of the signed bytes.
const signaturePrefix = "dscagent-mof-v1"

// MofSignaturePayload returns the exact bytes that are signed:
//
//	"dscagent-mof-v1|" + configName + "|" + lowercase(checksumHex) + "|" + agentID
//
// The configuration name and the agent identity are part of it: a signature cannot be
// moved to another configuration, nor a state file to another machine. A value that is
// not valid is an error, never a payload.
func MofSignaturePayload(configName, checksum, agentID string) ([]byte, error) {
	if err := names.ConfigName(configName); err != nil {
		return nil, fmt.Errorf("mofstore: signature: %w", err)
	}
	checksum = strings.ToLower(checksum)
	if !IsSHA256(checksum) {
		return nil, errors.New("mofstore: signature: the checksum is not 64 hex characters")
	}
	if err := names.AgentID(agentID); err != nil {
		return nil, fmt.Errorf("mofstore: signature: %w", err)
	}
	// The three rules above already exclude these bytes; the separator must stay
	// unambiguous if one of them is ever relaxed.
	for _, v := range []string{configName, checksum, agentID} {
		if strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == '|' }) {
			return nil, errors.New("mofstore: signature: forbidden character")
		}
	}
	return []byte(strings.Join([]string{signaturePrefix, configName, checksum, agentID}, "|")), nil
}

// MofSigner signs and verifies the payload of an applied configuration (see
// MofSignaturePayload), so a tampered stored MOF or a substituted state file is
// detected (brief 7.4, R9). Only the holder of the agent's private key can produce a
// valid signature. Today that key is a software key on disk: it does not stop a local
// administrator (see doc/agent/README.md). The Windows non-exportable key is R8.
type MofSigner interface {
	// Sign returns the base64 (standard) PKCS1v15 SHA-256 signature over payload.
	Sign(payload []byte) (string, error)
	// Verify reports whether sig is a valid signature over payload.
	Verify(payload []byte, sig string) bool
}

// NewMofSigner builds a MofSigner that signs with the agent's crypto.Signer and
// verifies with the certificate's public key (R8). The signer must be the
// private key corresponding to cert.
func NewMofSigner(signer crypto.Signer, cert *x509.Certificate) MofSigner {
	return &rsaMofSigner{signer: signer, pub: cert.PublicKey}
}

// rsaMofSigner is the portable signer: PKCS1v15 SHA-256. It works with an RSA
// private key and would also accept any crypto.Signer that signs PKCS1v15 for
// SHA-256 (e.g. the Windows CAPI-backed signer over the non-exportable key).
type rsaMofSigner struct {
	signer crypto.Signer
	pub    crypto.PublicKey
}

func (s *rsaMofSigner) Sign(payload []byte) (string, error) {
	if s.signer == nil {
		return "", fmt.Errorf("mofstore: mof signer has no private key")
	}
	hash := sha256.Sum256(payload)
	sig, err := s.signer.Sign(rand.Reader, hash[:], crypto.SHA256)
	if err != nil {
		return "", fmt.Errorf("mofstore: sign mof payload: %w", err)
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

func (s *rsaMofSigner) Verify(payload []byte, sig string) bool {
	raw, err := base64.StdEncoding.DecodeString(sig)
	if err != nil {
		return false
	}
	pub, ok := s.pub.(*rsa.PublicKey)
	if !ok {
		return false
	}
	hash := sha256.Sum256(payload)
	return rsa.VerifyPKCS1v15(pub, crypto.SHA256, hash[:], raw) == nil
}
