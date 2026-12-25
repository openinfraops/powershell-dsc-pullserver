package logx

import (
	"fmt"
	"os"
	"sync"
)

// RotatingWriter writes to a single file and rotates it when it exceeds
// maxBytes, keeping at most maxFiles files (path, path.1, ..., path.maxFiles).
// Rotation never fails the service: a write error is returned to the caller,
// which treats logging as best-effort.
type RotatingWriter struct {
	path     string
	maxBytes int64
	maxFiles int
	mu       sync.Mutex
	f        *os.File
	size     int64
}

// NewRotatingWriter opens (or creates) path for appending.
func NewRotatingWriter(path string, maxBytes int64, maxFiles int) (*RotatingWriter, error) {
	if maxFiles < 1 {
		maxFiles = 1
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	w := &RotatingWriter{path: path, maxBytes: maxBytes, maxFiles: maxFiles, f: f}
	if st, err := f.Stat(); err == nil {
		w.size = st.Size()
	}
	return w, nil
}

// Write appends p, rotating first if it would exceed maxBytes.
func (w *RotatingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.maxBytes > 0 && w.size > 0 && w.size+int64(len(p)) > w.maxBytes {
		if err := w.rotate(); err != nil {
			return 0, err
		}
	}
	n, err := w.f.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *RotatingWriter) rotate() error {
	if w.f != nil {
		w.f.Close()
		w.f = nil
	}
	// Drop the oldest file.
	_ = os.Remove(fmt.Sprintf("%s.%d", w.path, w.maxFiles))
	// Shift the chain down: path.(maxFiles-1) -> path.maxFiles, ..., path.1 -> path.2.
	for i := w.maxFiles - 1; i >= 1; i-- {
		src := fmt.Sprintf("%s.%d", w.path, i)
		if _, err := os.Stat(src); err != nil {
			// No such rotated file yet (first rotations), skip it.
			continue
		}
		if err := renameReplace(src, fmt.Sprintf("%s.%d", w.path, i+1)); err != nil {
			return err
		}
	}
	// Move the current file to .1.
	if err := renameReplace(w.path, w.path+".1"); err != nil {
		return err
	}
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	w.f = f
	w.size = 0
	return nil
}

// Close closes the underlying file. Subsequent writes are no-ops.
func (w *RotatingWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		return nil
	}
	err := w.f.Close()
	w.f = nil
	return err
}

// renameReplace renames src to dst, removing dst first if the platform refuses
// to rename over an existing file (Windows).
func renameReplace(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	if rmErr := os.Remove(dst); rmErr != nil && !os.IsNotExist(rmErr) {
		return rmErr
	}
	return os.Rename(src, dst)
}
