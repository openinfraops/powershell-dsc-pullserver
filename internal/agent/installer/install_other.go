//go:build !windows

package installer

import "errors"

// Install is unsupported off Windows (there is no Linux agent).
func Install(opts Options) error {
	return errors.New("installer.Install is unsupported on this platform")
}

// Uninstall is unsupported off Windows.
func Uninstall(opts Options, purge bool) error {
	return errors.New("installer.Uninstall is unsupported on this platform")
}

// StopService is unsupported off Windows.
func StopService() error {
	return errors.New("installer.StopService is unsupported on this platform")
}
