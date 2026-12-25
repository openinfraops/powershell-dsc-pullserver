//go:build windows

package store

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// freeDiskSpace returns the number of free bytes on the volume that contains
// path. It is used by the `migrate --check` report for SQLite (a migration can
// grow the database, so an operator should know how much headroom remains).
func freeDiskSpace(path string) (uint64, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	var free, total, totalFree uint64
	if err := windows.GetDiskFreeSpaceEx(p, &free, &total, &totalFree); err != nil {
		return 0, fmt.Errorf("GetDiskFreeSpaceEx(%q): %w", path, err)
	}
	return free, nil
}
