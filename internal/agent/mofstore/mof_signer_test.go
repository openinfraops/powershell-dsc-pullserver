package mofstore

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/paths"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// newTestMofSigner builds a real RSA signer + matching certificate for the
// portable MofSigner (R8).
func newTestMofSigner(t *testing.T) (MofSigner, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	return NewMofSigner(key, cert), key
}

func mofChecksum(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// TestMofSignerSignsAndVerifies: the portable signer produces a PKCS1v15
// SHA-256 signature over the payload and verifies it with the
// certificate's public key (R8).
func TestMofSignerSignsAndVerifies(t *testing.T) {
	signer, _ := newTestMofSigner(t)
	payload := []byte(mofChecksum([]byte("// mof")))
	sig, err := signer.Sign(payload)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if sig == "" {
		t.Fatalf("empty signature")
	}
	if !signer.Verify(payload, sig) {
		t.Fatalf("Verify must accept the signature it produced")
	}
}

// TestMofSignerRejectsTamper: a signature over one checksum does not verify for a
// different checksum, and a tampered signature is rejected (R8 fail closed).
func TestMofSignerRejectsTamper(t *testing.T) {
	signer, _ := newTestMofSigner(t)
	cs1 := []byte(mofChecksum([]byte("// mof v1")))
	cs2 := []byte(mofChecksum([]byte("// mof v2")))
	sig, err := signer.Sign(cs1)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if signer.Verify(cs2, sig) {
		t.Fatalf("Verify must reject a signature for a different checksum")
	}
	// A flipped signature byte must fail.
	raw := []byte(sig)
	raw[0] ^= 0xFF
	if signer.Verify(cs1, string(raw)) {
		t.Fatalf("Verify must reject a tampered signature")
	}
}

// TestMofSignerNilKeyErrors: a signer with no private key cannot sign (the
// engine degrades to hash-only when Signer is nil, but a non-nil signer must be
// usable).
func TestMofSignerNilKeyErrors(t *testing.T) {
	sig, err := (&rsaMofSigner{}).Sign([]byte("abc"))
	if err == nil {
		t.Fatalf("Sign with no key must error, got sig %q", sig)
	}
}

const (
	testAgentID  = "11111111-2222-3333-4444-555555555555"
	otherAgentID = "99999999-2222-3333-4444-555555555555"
)

// TestMofSignaturePayloadFormat: the exact signed bytes; the checksum is lowercased.
func TestMofSignaturePayloadFormat(t *testing.T) {
	sum := mofChecksum([]byte("// mof"))
	got, err := MofSignaturePayload("web.prod", strings.ToUpper(sum), testAgentID)
	if err != nil {
		t.Fatal(err)
	}
	if want := "dscagent-mof-v1|web.prod|" + sum + "|" + testAgentID; string(got) != want {
		t.Fatalf("payload = %q, want %q", got, want)
	}
}

// TestMofSignaturePayloadRejectsBadInput: a wrong part is an error, never a payload.
func TestMofSignaturePayloadRejectsBadInput(t *testing.T) {
	sum := mofChecksum([]byte("// mof"))
	for name, in := range map[string][3]string{
		"empty name":           {"", sum, testAgentID},
		"empty checksum":       {"web", "", testAgentID},
		"empty agent":          {"web", sum, ""},
		"separator in name":    {"a|b", sum, testAgentID},
		"separator in sum":     {"web", sum[:63] + "|", testAgentID},
		"separator in agent":   {"web", sum, testAgentID[:35] + "|"},
		"control byte in name": {"a\x01b", sum, testAgentID},
		"newline after agent":  {"web", sum, testAgentID + "\n"},
		"63 characters":        {"web", sum[:63], testAgentID},
		"not hexadecimal":      {"web", sum[:63] + "g", testAgentID},
		"invalid name":         {"../web", sum, testAgentID},
		"agent is not a GUID":  {"web", sum, "agent-1"},
	} {
		if got, err := MofSignaturePayload(in[0], in[1], in[2]); err == nil || got != nil {
			t.Errorf("%s: payload = %q, err = %v, want an error and no payload", name, got, err)
		}
	}
}

// signedStore returns a store with the same MOF stored for each name, and a state in
// which every configuration is signed by the signer for agentID.
func signedStore(t *testing.T, signer MofSigner, agentID string, configs ...string) (*Store, state.State) {
	t.Helper()
	layout, err := paths.New(filepath.Join(t.TempDir(), "work"), "localhost")
	if err != nil {
		t.Fatal(err)
	}
	s := New(layout, signer, time.Now)
	mof := []byte("// mof")
	sum := mofChecksum(mof)
	st := state.State{Enrolled: true, AgentID: agentID, ConfigNames: configs, Configs: map[string]state.ConfigState{}}
	for _, name := range configs {
		if err := s.Save(name, sum, mof); err != nil {
			t.Fatal(err)
		}
		payload, err := MofSignaturePayload(name, sum, agentID)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := signer.Sign(payload)
		if err != nil {
			t.Fatal(err)
		}
		st.Configs[name] = state.ConfigState{Checksum: sum, Signature: sig}
	}
	if f := s.Verify(st); len(f) != 0 {
		t.Fatalf("the signed state does not verify: %v", f)
	}
	return s, st
}

func wantMarkers(t *testing.T, failures []Failure, want ...string) {
	t.Helper()
	var got []string
	for _, f := range failures {
		got = append(got, f.Marker())
	}
	if !slices.Equal(got, want) {
		t.Fatalf("markers = %q, want %q", got, want)
	}
}

// TestSignatureCoversConfigName: a signature made for one configuration is not valid
// for another one with the same checksum on the same agent.
func TestSignatureCoversConfigName(t *testing.T) {
	signer, _ := newTestMofSigner(t)
	s, st := signedStore(t, signer, testAgentID, "a", "b")
	st.Configs["b"] = st.Configs["a"]
	wantMarkers(t, s.Verify(st), "signature_invalid:b")
}

// TestSignatureCoversAgentID: the same state with another agent identity is rejected,
// even with the same key.
func TestSignatureCoversAgentID(t *testing.T) {
	signer, _ := newTestMofSigner(t)
	s, st := signedStore(t, signer, testAgentID, "a")
	st.AgentID = otherAgentID
	wantMarkers(t, s.Verify(st), "signature_invalid:a")
}
