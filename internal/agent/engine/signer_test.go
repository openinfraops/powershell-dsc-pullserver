package engine

import (
	"crypto/sha256"
	"encoding/hex"
)

func mofChecksum(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// The agent identities of the tests: a signature needs a real GUID.
const (
	testAgentID  = "11111111-2222-3333-4444-555555555555"
	otherAgentID = "99999999-2222-3333-4444-555555555555"
)

// fakeMofSigner is a deterministic fake: the signature is "sig-" and the payload.
type fakeMofSigner struct{ calls int }

func (f *fakeMofSigner) Sign(payload []byte) (string, error) {
	f.calls++
	return "sig-" + string(payload), nil
}

func (f *fakeMofSigner) Verify(payload []byte, sig string) bool {
	return sig == "sig-"+string(payload)
}

// fakeSig is the signature the fake signer makes for a configuration.
func fakeSig(name, checksum, agentID string) string {
	return "sig-dscagent-mof-v1|" + name + "|" + checksum + "|" + agentID
}
