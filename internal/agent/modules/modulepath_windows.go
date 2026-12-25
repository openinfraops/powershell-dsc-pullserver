//go:build windows

package modules

import (
	"errors"
	"path/filepath"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// readLocations reads the machine value in the registry, not the environment of this
// process: that one is as old as the process, and a console adds its own directories.
func readLocations() (locations, error) {
	var l locations
	programs, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return l, err
	}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return l, err
	}
	l.allUsers = filepath.Join(programs, "WindowsPowerShell", "Modules")
	l.psHome = filepath.Join(system, "WindowsPowerShell", "v1.0", "Modules")

	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`, registry.QUERY_VALUE)
	if err != nil {
		return l, err
	}
	defer k.Close()
	raw, _, err := k.GetStringValue("PSModulePath")
	if errors.Is(err, registry.ErrNotExist) {
		return l, nil
	}
	if err != nil {
		return l, err
	}
	l.machine, err = registry.ExpandString(raw)
	return l, err
}
