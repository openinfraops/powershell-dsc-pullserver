package state

import (
	"path/filepath"
	"testing"
)

func TestTryRunLockIsExclusive(t *testing.T) {
	s := NewStore(filepath.Join(t.TempDir(), "state.json"))
	release, ok, err := s.TryRunLock()
	if err != nil || !ok {
		t.Fatalf("first lock: ok=%v err=%v", ok, err)
	}
	if _, ok, err := s.TryRunLock(); err != nil || ok {
		t.Fatalf("second lock: ok=%v err=%v, want busy", ok, err)
	}
	release()
	release, ok, err = s.TryRunLock()
	if err != nil || !ok {
		t.Fatalf("after release: ok=%v err=%v", ok, err)
	}
	release()
}
