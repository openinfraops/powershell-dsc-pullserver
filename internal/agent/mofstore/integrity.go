package mofstore

import (
	"crypto/sha256"
	"encoding/hex"
	"os"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// Intact reports whether Verify finds nothing.
func (s *Store) Intact(st state.State) bool {
	return len(s.Verify(st)) == 0
}

// Verify returns the bound configurations whose stored MOF must not be trusted: its
// bytes do not have the recorded checksum (a tampered or corrupted copy), or the
// recorded signature does not verify (a substituted state file: the checksum was
// swapped to match a tampered MOF, or the file comes from another machine), or it
// cannot be verified because there is no signer. Each one is logged with event 1700.
// Only a SHA-256 checksum is checked; a MOF that is not stored is not a failure here.
func (s *Store) Verify(st state.State) []Failure {
	var failures []Failure
	for _, name := range st.ConfigNames {
		if f := s.verifyOne(st, name); f != nil {
			failures = append(failures, *f)
		}
	}
	return failures
}

func (s *Store) verifyOne(st state.State, name string) *Failure {
	cs := st.Configs[name]
	if !IsSHA256(cs.Checksum) {
		return nil
	}
	if cs.Signature != "" {
		if s.Signer == nil {
			// Fail closed: a missing signer must not turn the signature off.
			f := &Failure{Name: name, Reason: ReasonUnverifiable}
			s.integrity("the signature of the stored MOF cannot be verified", *f, cs.Checksum)
			return f
		}
		payload, err := MofSignaturePayload(name, cs.Checksum, st.AgentID)
		if err != nil || !s.Signer.Verify(payload, cs.Signature) {
			f := &Failure{Name: name, Reason: ReasonSignatureInvalid}
			s.integrity("the signature of the stored MOF is not valid", *f, cs.Checksum)
			return f
		}
	}
	data, err := os.ReadFile(s.Path(name, cs.Checksum))
	if err != nil {
		// No stored MOF yet (nothing applied): not an integrity failure.
		return nil
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != cs.Checksum {
		f := &Failure{Name: name, Reason: ReasonIntegrity}
		s.integrity("the stored MOF does not have its recorded checksum", *f, cs.Checksum)
		return f
	}
	return nil
}

// Trusted returns nil when the stored MOF for name/checksum can be applied: it is
// there, it has the checksum and, when it is the applied version, its signature
// verifies.
func (s *Store) Trusted(st state.State, name, checksum string) *Failure {
	if st.Configs[name].Checksum == checksum {
		if f := s.verifyOne(st, name); f != nil {
			return f
		}
	}
	if !s.Matches(name, checksum) {
		f := &Failure{Name: name, Reason: ReasonIntegrity}
		s.integrity("the stored MOF is missing or altered", *f, checksum)
		return f
	}
	return nil
}

// IsSHA256 reports whether s is a 64-character lowercase hex string (the
// canonical SHA-256 the engine stores for a verified MOF).
func IsSHA256(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}
