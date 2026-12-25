package mofstore

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// WriteFile writes data (a MOF) to path atomically: it writes to a temp file in the
// same directory, fsyncs, then renames it over the destination. A failed or
// interrupted write never leaves a half-written MOF at the destination (brief
// §7.4). The path is fully determined by the caller (the on-disk layout in the
// paths package), so no server-supplied name is interpolated here.
func WriteFile(path string, mof []byte) (string, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("mofstore: create dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".mof-*.tmp")
	if err != nil {
		return "", fmt.Errorf("mofstore: create temp mof: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename

	if _, err := tmp.Write(mof); err != nil {
		tmp.Close()
		return "", fmt.Errorf("mofstore: write temp mof: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return "", fmt.Errorf("mofstore: sync temp mof: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("mofstore: close temp mof: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		if rmErr := os.Remove(path); rmErr != nil && !os.IsNotExist(rmErr) {
			return "", fmt.Errorf("mofstore: remove existing mof: %w", rmErr)
		}
		if err := os.Rename(tmpName, path); err != nil {
			return "", fmt.Errorf("mofstore: rename mof: %w", err)
		}
	}
	return path, nil
}

// CopyFile copies src to dst atomically, re-reading the source bytes so the
// destination is a byte-identical copy of what is on disk. It is used to hand a
// verified MOF to the apply script with no gap between check and use.
func CopyFile(src, dst string) (string, error) {
	in, err := os.Open(src)
	if err != nil {
		return "", fmt.Errorf("mofstore: open %s: %w", src, err)
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return "", fmt.Errorf("mofstore: create run dir: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".runmof-*.tmp")
	if err != nil {
		return "", fmt.Errorf("mofstore: create temp run mof: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return "", fmt.Errorf("mofstore: copy %s: %w", src, err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return "", fmt.Errorf("mofstore: sync run mof: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("mofstore: close run mof: %w", err)
	}
	if err := os.Rename(tmpName, dst); err != nil {
		if rmErr := os.Remove(dst); rmErr != nil && !os.IsNotExist(rmErr) {
			return "", fmt.Errorf("mofstore: remove existing run mof: %w", rmErr)
		}
		if err := os.Rename(tmpName, dst); err != nil {
			return "", fmt.Errorf("mofstore: rename run mof: %w", err)
		}
	}
	return dst, nil
}

// RemoveAll best-effort removes a path and its contents. It is used to clean up
// per-run directories after a run (brief §7.4); a failure is logged by the
// caller, never fatal.
func RemoveAll(path string) error {
	if path == "" {
		return nil
	}
	return os.RemoveAll(path)
}
