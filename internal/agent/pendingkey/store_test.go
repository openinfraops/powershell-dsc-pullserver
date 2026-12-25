package pendingkey

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// fakeProtector is a reversible, non-DPAPI transformer used so the logic can be
// tested off the real crypto. It encodes so the raw key never appears on disk.
type fakeProtector struct{}

func (fakeProtector) Protect(p []byte) ([]byte, error) {
	rev := make([]byte, len(p))
	for i := range p {
		rev[len(p)-1-i] = p[i]
	}
	return []byte(base64.StdEncoding.EncodeToString(rev)), nil
}

func (fakeProtector) Unprotect(b []byte) ([]byte, error) {
	rev, err := base64.StdEncoding.DecodeString(string(b))
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(rev))
	for i := range rev {
		out[len(rev)-1-i] = rev[i]
	}
	return out, nil
}

func TestSetGetRoundTrip(t *testing.T) {
	s := NewStore(filepath.Join(t.TempDir(), "key.bin"), fakeProtector{}, time.Hour)
	key := []byte("super-secret-registration-key")
	if err := s.Set(key); err != nil {
		t.Fatalf("Set: %v", err)
	}
	got, err := s.Get()
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !bytes.Equal(got, key) {
		t.Fatalf("Get = %q, want %q", got, key)
	}
	if s.State() != StatePending {
		t.Fatalf("State = %v, want pending", s.State())
	}
}

func TestKeyNeverStoredInPlainText(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.bin")
	s := NewStore(path, fakeProtector{}, time.Hour)
	key := []byte("never-print-this-secret")
	if err := s.Set(key); err != nil {
		t.Fatalf("Set: %v", err)
	}
	onDisk, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if bytes.Contains(onDisk, key) {
		t.Fatalf("the raw key appears in the on-disk enrolment file")
	}
	if bytes.Equal(onDisk, key) {
		t.Fatalf("on-disk enrolment file is the raw key")
	}
}

func TestExpiry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.bin")
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s := NewStore(path, fakeProtector{}, time.Hour)
	s.now = func() time.Time { return base }
	if err := s.Set([]byte("abc")); err != nil {
		t.Fatalf("Set: %v", err)
	}
	s.now = func() time.Time { return base.Add(2 * time.Hour) }
	if _, err := s.Get(); !errors.Is(err, ErrExpired) {
		t.Fatalf("Get after expiry = %v, want ErrExpired", err)
	}
	if s.State() != StateExpired {
		t.Fatalf("State = %v, want expired", s.State())
	}
}

func TestClearAndMissing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.bin")
	s := NewStore(path, fakeProtector{}, time.Hour)
	if err := s.Set([]byte("abc")); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if err := s.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if s.Exists() {
		t.Fatalf("Exists = true after Clear")
	}
	if s.State() != StateNone {
		t.Fatalf("State = %v, want none", s.State())
	}
	if _, err := s.Get(); !os.IsNotExist(err) {
		t.Fatalf("Get after Clear = %v, want NotExist", err)
	}
}

func TestEmptyKeyRejected(t *testing.T) {
	s := NewStore(filepath.Join(t.TempDir(), "key.bin"), fakeProtector{}, time.Hour)
	if err := s.Set(nil); err == nil {
		t.Fatalf("Set(nil) succeeded, want error")
	}
}
