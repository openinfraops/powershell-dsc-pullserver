//go:build !windows

package store

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// freeDiskSpace returns the number of free bytes on the volume that contains
// path. It is used by the `migrate --check` report for SQLite (a migration can
// grow the database, so an operator should know how much headroom remains).
func freeDiskSpace(path string) (uint64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, fmt.Errorf("Statfs(%q): %w", path, err)
	}
	// The kernel never reports negative block counts, but the fields are signed
	// on some platforms: guard them so the int64->uint64 conversion below can
	// never widen a negative value into a huge positive one (gosec G115). Compare
	// the raw fields (never a uint64->int64 conversion, which gosec also flags).
	if st.Bsize < 0 || st.Bavail < 0 {
		return 0, fmt.Errorf("Statfs(%q): negative block counts", path)
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil // #nosec G115 -- non-negative statfs counters, checked above
}
