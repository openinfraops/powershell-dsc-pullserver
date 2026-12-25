package dscpm

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
)

// ErrChecksum is a typed error returned when a download's checksum cannot be
// verified. It lets the engine distinguish a checksum/integrity failure from a
// transport error, and it must fail closed (never use an unverified download).
type ErrChecksum struct {
	Reason string
}

func (e *ErrChecksum) Error() string {
	return fmt.Sprintf("dscpm: checksum: %s", e.Reason)
}

// VerifyChecksum checks the response's Checksum and ChecksumAlgorithm headers
// against the downloaded bytes and returns the canonical (lowercase hex) SHA-256
// checksum on success. A missing Checksum or ChecksumAlgorithm header, an
// unsupported algorithm, or a mismatch is a typed *ErrChecksum (fail closed): the
// caller must not use or store the download. The server sends SHA-256 as
// uppercase base16; legacy module rows may be base64, so both are accepted.
func VerifyChecksum(data []byte, hdr http.Header) (string, error) {
	alg := hdr.Get("ChecksumAlgorithm")
	if alg == "" {
		return "", &ErrChecksum{Reason: "missing ChecksumAlgorithm header"}
	}
	if !strings.EqualFold(alg, "SHA-256") {
		return "", &ErrChecksum{Reason: fmt.Sprintf("unsupported ChecksumAlgorithm %q (want SHA-256)", alg)}
	}
	want := hdr.Get("Checksum")
	if want == "" {
		return "", &ErrChecksum{Reason: "missing Checksum header"}
	}
	sum := sha256.Sum256(data)
	if !checksumMatches(sum[:], want) {
		return "", &ErrChecksum{Reason: "checksum mismatch"}
	}
	return hex.EncodeToString(sum[:]), nil
}

// checksumMatches reports whether a raw digest equals a header value that may be
// base16 (case-insensitive) or base64 (std or raw, for legacy module rows).
func checksumMatches(sum []byte, want string) bool {
	hexLower := hex.EncodeToString(sum)
	if want == hexLower || want == strings.ToUpper(hexLower) {
		return true
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		if enc.EncodeToString(sum) == want {
			return true
		}
	}
	return false
}
