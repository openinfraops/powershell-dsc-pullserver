package cryptosecret

import "testing"

func TestEncryptDecryptRoundTrip(t *testing.T) {
	key, err := DeriveKey("aVWtV3rT6sJkL2xQ9eBfG7hN1uVtX4yC5zR8aW0sD3m")
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	secret := "ghp_MyPersonalAccessToken123"
	enc, err := Encrypt(key, secret)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if !IsEncrypted(enc) {
		t.Fatalf("Encrypt output is missing the enc:v1: prefix: %q", enc)
	}
	if enc == secret {
		t.Fatal("Encrypt returned plaintext")
	}
	got, err := Decrypt(key, enc)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if got != secret {
		t.Fatalf("round-trip mismatch: got %q want %q", got, secret)
	}
}

func TestDecryptIsNondeterministic(t *testing.T) {
	key, _ := DeriveKey("0123456789abcdef0123456789abcdef")
	a, _ := Encrypt(key, "same-value")
	b, _ := Encrypt(key, "same-value")
	if a == b {
		t.Fatal("Encrypt produced the same ciphertext twice; nonce is not being refreshed")
	}
}

func TestDecryptWrongKeyFails(t *testing.T) {
	k1, _ := DeriveKey("11111111111111111111111111111111")
	k2, _ := DeriveKey("22222222222222222222222222222222")
	enc, _ := Encrypt(k1, "secret")
	if _, err := Decrypt(k2, enc); err == nil {
		t.Fatal("Decrypt with the wrong key did not fail")
	}
}

func TestLegacyPlaintextPassesThrough(t *testing.T) {
	key, _ := DeriveKey("0123456789abcdef0123456789abcdef")
	legacy := "plaintext-credential"
	got, err := Decrypt(key, legacy)
	if err != nil {
		t.Fatalf("Decrypt of legacy plaintext: %v", err)
	}
	if got != legacy {
		t.Fatalf("legacy plaintext was mutated: got %q", got)
	}
	if IsEncrypted(legacy) {
		t.Fatal("legacy plaintext wrongly flagged as encrypted")
	}
}

func TestDeriveKeyBase64url32Bytes(t *testing.T) {
	// 32 random bytes base64url (unpadded) -> exact 32-byte key.
	// "aaaa"*8 in base64url is 24 bytes; use a known 32-byte value.
	enc := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" // 43 chars -> 32 bytes
	key, err := DeriveKey(enc)
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	if len(key) != 32 {
		t.Fatalf("key length = %d, want 32", len(key))
	}
}

func TestDeriveKeyPassphrase(t *testing.T) {
	key, err := DeriveKey("a passphrase of my own choosing")
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	if len(key) != 32 {
		t.Fatalf("key length = %d, want 32", len(key))
	}
}

func TestDeriveKeyEmptyFails(t *testing.T) {
	if _, err := DeriveKey(""); err == nil {
		t.Fatal("DeriveKey of empty value did not fail")
	}
}

func TestEncryptEmpty(t *testing.T) {
	key, _ := DeriveKey("0123456789abcdef0123456789abcdef")
	enc, err := Encrypt(key, "")
	if err != nil {
		t.Fatalf("Encrypt empty: %v", err)
	}
	if enc != "" {
		t.Fatalf("Encrypt of empty returned %q", enc)
	}
}
