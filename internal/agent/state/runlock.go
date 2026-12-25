package state

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// runLockFileName keeps the service and a CLI command from running a
// configuration at the same time.
const runLockFileName = "run.lock"

// TryRunLock takes the run lock without waiting. ok is false when another
// process holds it. The operating system releases it when its process ends.
func (s *Store) TryRunLock() (release func(), ok bool, err error) {
	path := filepath.Join(filepath.Dir(s.path), runLockFileName)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, false, fmt.Errorf("state: create dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, false, fmt.Errorf("state: open run lock: %w", err)
	}
	if err := tryLock(f); err != nil {
		_ = f.Close()
		if errors.Is(err, errLocked) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("state: run lock: %w", err)
	}
	return func() { unlock(f); _ = f.Close() }, true, nil
}
