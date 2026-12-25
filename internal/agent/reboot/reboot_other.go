//go:build !windows

package reboot

import (
	"context"
	"time"
)

// newPlatformDetector returns a stub detector on non-Windows platforms. The
// dsc-agent is Windows-only; this keeps it testable and cross-compilable.
func newPlatformDetector() Detector {
	return &unsupportedDetector{}
}

type unsupportedDetector struct{}

func (u *unsupportedDetector) Pending(ctx context.Context) (bool, error) {
	return false, ErrNotSupported
}

func trigger(ctx context.Context) error {
	return ErrNotSupported
}

func bootTime() (time.Time, error) {
	return time.Time{}, ErrNotSupported
}
