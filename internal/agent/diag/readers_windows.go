//go:build windows

package diag

import (
	"context"
	"fmt"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// The WinHTTP machine proxy and the SYSTEM (HKU\.DEFAULT) per-user proxy both
// live under "Internet Settings" in their respective hives. An empty ProxyEnable
// or ProxyServer means no proxy. VERIFY(D2): which source the LCM reads and
// whether it honours <local> and wildcards (lab).
const internetSettingsPath = `SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings`

func newProxyReader() ProxyReader { return windowsProxyReader{} }

type windowsProxyReader struct{}

func (windowsProxyReader) Read(ctx context.Context) (ProxyFacts, error) {
	winhttp, err := readProxy(registry.LOCAL_MACHINE, internetSettingsPath)
	if err != nil {
		return ProxyFacts{}, fmt.Errorf("diag: read winhttp proxy: %w", err)
	}
	perUser, err := readProxy(registry.USERS, internetSettingsPath)
	if err != nil {
		return ProxyFacts{}, fmt.Errorf("diag: read per-user proxy: %w", err)
	}
	return ProxyFacts{WinHTTP: winhttp, PerUser: perUser}, nil
}

// readProxy reads ProxyEnable/ProxyServer. An absent or disabled proxy yields "".
func readProxy(root registry.Key, path string) (string, error) {
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		// Absent key => no proxy, not an error.
		if err == registry.ErrNotExist {
			return "", nil
		}
		return "", err
	}
	defer k.Close()
	enabled, _, err := k.GetIntegerValue("ProxyEnable")
	if err != nil || enabled == 0 {
		return "", nil
	}
	server, _, err := k.GetStringValue("ProxyServer")
	if err != nil {
		return "", nil
	}
	return server, nil
}

func newDiskReader() DiskReader { return windowsDiskReader{} }

type windowsDiskReader struct{}

// FreeBytes returns the free space available to the caller on the volume that
// contains path.
func (windowsDiskReader) FreeBytes(path string) (uint64, error) {
	pp, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, fmt.Errorf("diag: disk path %q: %w", path, err)
	}
	var free uint64
	if err := windows.GetDiskFreeSpaceEx(pp, &free, nil, nil); err != nil {
		return 0, fmt.Errorf("diag: GetDiskFreeSpaceEx %q: %w", path, err)
	}
	return free, nil
}
