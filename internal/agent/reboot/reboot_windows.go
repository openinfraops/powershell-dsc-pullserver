//go:build windows

package reboot

import (
	"context"
	"fmt"
	"os/exec"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// pendingMarkers are registry keys/values that indicate a reboot is pending.
// Any of them present/true means the OS wants a reboot.
var pendingMarkers = []struct {
	path string
	name string
}{
	{`SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`, ""},
	{`SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`, ""},
	{`SYSTEM\CurrentControlSet\Control\Session Manager`, "PendingFileRenameOperations"},
}

// newPlatformDetector returns the Windows registry-based detector.
func newPlatformDetector() Detector {
	return &windowsDetector{}
}

// windowsDetector reads the registry markers.
type windowsDetector struct{}

// Pending reports whether any reboot marker is set.
func (d *windowsDetector) Pending(ctx context.Context) (bool, error) {
	for _, m := range pendingMarkers {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, m.path, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		if m.name == "" {
			// A marker keyed only by path is the signal by its existence.
			k.Close()
			return true, nil
		}
		// PendingFileRenameOperations is a REG_MULTI_SZ, which GetStringValue cannot
		// read.
		list, _, err := k.GetStringsValue(m.name)
		k.Close()
		if err == nil && len(list) > 0 {
			return true, nil
		}
	}
	return false, nil
}

// trigger restarts the machine after 30 seconds, so that the state is on disk and
// the service can stop.
func trigger(ctx context.Context) error {
	cmd := exec.CommandContext(ctx, "shutdown", "/r", "/t", "30", "/c", "dsc-agent: the applied configuration requires a reboot")
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("reboot: shutdown: %w", err)
	}
	return nil
}

// bootTime derives the start of the OS from its uptime.
func bootTime() (time.Time, error) {
	return time.Now().Add(-windows.DurationSinceBoot()), nil
}
