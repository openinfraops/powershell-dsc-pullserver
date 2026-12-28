//go:build windows

package config

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var procSetFileSecurity = windows.NewLazySystemDLL("advapi32.dll").NewProc("SetFileSecurityW")

// copyAccess gives the file to the access rights (DACL) of the file from. A renamed file
// keeps its own, not those of the file that it replaces. SetFileSecurity writes the list
// as it is, where SetNamedSecurityInfo computes the inherited rights again.
func copyAccess(from, to string) error {
	sd, err := windows.GetNamedSecurityInfo(from, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	if ok, _, err := procSetFileSecurity.Call(uintptr(unsafe.Pointer(name)), windows.DACL_SECURITY_INFORMATION, uintptr(unsafe.Pointer(sd))); ok == 0 {
		return err
	}
	return nil
}
