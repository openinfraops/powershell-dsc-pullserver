package utils

import (
	"os"
	"path/filepath"
)

// ExePath returns the absolute path of the currently running executable.
func ExePath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.Abs(exe)
}
