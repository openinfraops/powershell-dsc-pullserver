package state

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// The CLI and the service are two processes that write the same state file: the
// mutex of a Store is not enough. Every read-change-write cycle holds an exclusive
// lock on a separate file, because the state file itself is replaced by a rename.
const (
	lockFileName = "state.lock"
	lockWait     = 10 * time.Second
	lockRetry    = 50 * time.Millisecond
	// renameRetries x lockRetry = 1 second.
	renameRetries = 20
)

// errLocked is returned by tryLock when another process holds the lock.
var errLocked = errors.New("locked by another process")

// lock takes the inter-process lock and returns the function that releases it. It
// waits 10 seconds at most. The operating system releases the lock when the process
// that holds it ends, so a crash never leaves the state locked.
func (s *Store) lock() (func(), error) {
	path := filepath.Join(filepath.Dir(s.path), lockFileName)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("state: create dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("state: open lock: %w", err)
	}
	deadline := time.Now().Add(s.lockWait)
	for {
		err := tryLock(f)
		if err == nil {
			return func() { unlock(f); _ = f.Close() }, nil
		}
		if !errors.Is(err, errLocked) || time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("state: lock %s: %w", path, err)
		}
		time.Sleep(lockRetry)
	}
}
