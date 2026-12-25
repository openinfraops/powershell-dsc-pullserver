package reboot

import (
	"context"
	"errors"
	"time"
)

// Detector reports whether the OS has a pending reboot, whatever asked for it. It
// is for diagnostics only: the agent never acts on it. The Windows implementation
// inspects the well-known registry markers; a non-Windows stub is unsupported.
type Detector interface {
	Pending(ctx context.Context) (bool, error)
}

// NewDetector returns the platform reboot detector.
func NewDetector() Detector {
	return newPlatformDetector()
}

// ErrNotSupported is returned when the platform cannot detect/trigger a reboot.
var ErrNotSupported = errors.New("reboot: not supported on this platform")

// Machine is the machine the agent runs on.
type Machine struct{}

// TriggerReboot asks the OS to restart in 30 seconds and returns at once.
func (Machine) TriggerReboot(ctx context.Context) error { return trigger(ctx) }

// BootTime returns when the OS was started.
func (Machine) BootTime() (time.Time, error) { return bootTime() }
