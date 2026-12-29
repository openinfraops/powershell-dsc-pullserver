//go:build !windows

package config

import (
	"os"
	"syscall"
)

// copyAccess gives the file to the mode and the owner of the file from.
func copyAccess(from, to string) error {
	info, err := os.Stat(from)
	if err != nil {
		return err
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if err := os.Chown(to, int(st.Uid), int(st.Gid)); err != nil {
			return err
		}
	}
	return os.Chmod(to, info.Mode().Perm())
}
