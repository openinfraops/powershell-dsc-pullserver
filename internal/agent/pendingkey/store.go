// Package pendingkey persists the pending registration key on the node so a
// service retry can complete enrolment without a human. The key is held only
// while pending: it is stored as a machine-DPAPI blob, never in plain text, and
// is destroyed on success, on expiry or on `enroll --cancel`.
package pendingkey

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Protector seals and opens the pending key. DPAPI is the machine implementation
// (Windows); tests supply a fake.
type Protector interface {
	Protect(plaintext []byte) ([]byte, error)
	Unprotect(blob []byte) ([]byte, error)
}

// State describes the pending-enrolment status reported by `config show`.
type State int

const (
	// StateNone means no pending key is stored.
	StateNone State = iota
	// StatePending means a key is stored and has not yet enrolled/expired.
	StatePending
	// StateExpired means a key was stored but its enrolment timeout elapsed.
	StateExpired
)

func (s State) String() string {
	switch s {
	case StatePending:
		return "pending"
	case StateExpired:
		return "expired"
	default:
		return "none"
	}
}

// ErrExpired is returned by Get when the stored key is past its enrolment
// timeout.
var ErrExpired = fmt.Errorf("enrolment key expired")

// pendingPayload is what is protected before it reaches disk. The key is never
// written in the clear.
type pendingPayload struct {
	Key     []byte    `json:"key"`
	Created time.Time `json:"created"`
}

// Store persists a single pending key to a protected file.
type Store struct {
	path    string
	prot    Protector
	now     func() time.Time
	timeout time.Duration
}

// NewStore returns a Store writing to path, protected by prot, expiring after
// timeout. now defaults to time.Now.
func NewStore(path string, prot Protector, timeout time.Duration) *Store {
	return &Store{
		path:    path,
		prot:    prot,
		now:     time.Now,
		timeout: timeout,
	}
}

// SetClock overrides the time source used to compute expiry (tests only). The
// production code never changes the clock.
func (s *Store) SetClock(now func() time.Time) { s.now = now }

// Set stores key as a protected blob.
func (s *Store) Set(key []byte) error {
	if len(key) == 0 {
		return fmt.Errorf("enrolment: empty key")
	}
	raw, err := json.Marshal(pendingPayload{Key: key, Created: s.now().UTC()})
	if err != nil {
		return fmt.Errorf("enrolment: encode pending key: %w", err)
	}
	blob, err := s.prot.Protect(raw)
	if err != nil {
		return fmt.Errorf("enrolment: protect key: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return fmt.Errorf("enrolment: create dir: %w", err)
	}
	// 0600 elsewhere; on Windows the directory ACL (SYSTEM/Administrators) is
	// applied by the installer (WP11).
	if err := os.WriteFile(s.path, blob, 0o600); err != nil {
		return fmt.Errorf("enrolment: write key file: %w", err)
	}
	return nil
}

// Get returns the pending key. It returns ErrExpired if the key is past its
// enrolment timeout.
func (s *Store) Get() ([]byte, error) {
	blob, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, os.ErrNotExist
		}
		return nil, err
	}
	raw, err := s.prot.Unprotect(blob)
	if err != nil {
		return nil, fmt.Errorf("enrolment: unprotect key: %w", err)
	}
	var p pendingPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("enrolment: decode pending key: %w", err)
	}
	if len(p.Key) == 0 {
		return nil, fmt.Errorf("enrolment: stored key is empty")
	}
	if s.timeout > 0 && s.now().Sub(p.Created) > s.timeout {
		return nil, ErrExpired
	}
	return p.Key, nil
}

// Clear removes the pending key file if present.
func (s *Store) Clear() error {
	err := os.Remove(s.path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// Exists reports whether the key file is present.
func (s *Store) Exists() bool {
	_, err := os.Stat(s.path)
	return err == nil
}

// State reports the pending-enrolment state.
func (s *Store) State() State {
	if !s.Exists() {
		return StateNone
	}
	if _, err := s.Get(); err == ErrExpired {
		return StateExpired
	}
	return StatePending
}
