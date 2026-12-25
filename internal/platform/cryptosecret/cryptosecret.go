// Package cryptosecret provides authenticated encryption at rest for secrets
// that must never be stored in plaintext in the database — currently the
// configuration-repository Git credential (repository_password).
//
// Values are encrypted with AES-256-GCM under a key derived from an
// operator-supplied dsc_pullserver.credential_encryption_key that lives outside
// the database (in config.json, which is gitignored and written 0600). The
// stored representation is versioned with a clear "enc:v1:" prefix so legacy
// plaintext values can be detected and migrated, and so the format can evolve.
//
// The secret is only ever decrypted in memory at the point of use (building the
// Git HTTP BasicAuth); the database, backups, exports and diagnostics only ever
// see ciphertext.
package cryptosecret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
)

// prefix marks a value encrypted by this package. A stored value without this
// prefix is a legacy plaintext value that must be migrated at startup.
const prefix = "enc:v1:"

// IsEncrypted reports whether a stored value carries the encrypted-at-rest
// prefix. Values without it are treated as legacy plaintext.
func IsEncrypted(stored string) bool {
	return strings.HasPrefix(stored, prefix)
}

// DeriveKey turns an operator-supplied credential_encryption_key value into a
// 32-byte AES-256 key. It accepts either:
//
//   - a base64url (RFC 4648 "URL-safe", padded or unpadded) encoding of exactly
//     32 random bytes — what scripts/Generate-CredentialEncryptionKey.ps1
//     produces, or
//   - any other string, which is SHA-256 hashed (so a passphrase works too, at
//     the cost of less entropy than a fully random key).
//
// An empty value returns an error so the caller can refuse to start rather than
// silently run with an insecure key.
func DeriveKey(encoded string) ([]byte, error) {
	s := strings.TrimSpace(encoded)
	if s == "" {
		return nil, errors.New("dsc_pullserver.credential_encryption_key is empty")
	}
	// Prefer a base64url-encoded 32-byte random key (the generator's output).
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding} {
		if raw, err := enc.DecodeString(s); err == nil && len(raw) == 32 {
			return raw, nil
		}
	}
	// Otherwise fall back to hashing the supplied value (passphrase).
	h := sha256.Sum256([]byte(s))
	return h[:], nil
}

// Encrypt returns an AES-256-GCM ciphertext for plaintext, prefixed with the
// version marker. A fresh random 96-bit nonce is generated for every call.
// An empty plaintext is returned unchanged (nothing to protect).
func Encrypt(key []byte, plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	// Seal appends the ciphertext to nonce; GCM's Seal with nonce passed as
	// dst produces nonce||ciphertext||tag in a single slice.
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return prefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// Decrypt reverses Encrypt. A stored value without the version prefix is
// returned unchanged (legacy plaintext) so callers handle or migrate it
// explicitly rather than failing on values that were never encrypted.
func Decrypt(key []byte, stored string) (string, error) {
	if stored == "" || !IsEncrypted(stored) {
		return stored, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, prefix))
	if err != nil {
		return "", fmt.Errorf("decode stored credential: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonceSize := gcm.NonceSize()
	if len(raw) < nonceSize {
		return "", errors.New("stored credential is too short to be valid ciphertext")
	}
	nonce, ciphertext := raw[:nonceSize], raw[nonceSize:]
	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", errors.New("failed to decrypt stored credential (wrong key or tampered data)")
	}
	return string(plain), nil
}
