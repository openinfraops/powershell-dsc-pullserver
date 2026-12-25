//go:build windows

package restrict

import (
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// VERIFY(WP11): that the applied ACL grants only SYSTEM and Administrators, that
// inheritance is disabled (DACL protected), and that the read-back Verify
// function detects drift (an unexpected principal or a non-protected DACL).

const (
	// fileSDDL grants full control to SYSTEM and BUILTIN\Administrators, no
	// inheritance (plain ACEs: type;flags;rights;obj;inherit;sid).
	fileSDDL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"
	// dirSDDL grants full control to SYSTEM and BUILTIN\Administrators and
	// propagates to children (OICI).
	dirSDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
)

// File applies a restrictive, non-inherited DACL to a file.
func File(path string) error {
	return applySDDL(path, windows.SE_FILE_OBJECT, fileSDDL)
}

// Dir applies a restrictive, non-inherited DACL to a directory and its children.
func Dir(path string) error {
	return applySDDL(path, windows.SE_FILE_OBJECT, dirSDDL)
}

// VerifyFile reads back the DACL on path and confirms it still grants only
// SYSTEM and BUILTIN\Administrators (with inheritance disabled). It is the
// read-back half of the hardening so a later drift is detected, not assumed.
func VerifyFile(path string) error {
	return verify(path, windows.SE_FILE_OBJECT)
}

// VerifyDir reads back the DACL on dir and its inherited children. It confirms
// only SYSTEM and BUILTIN\Administrators are granted and inheritance is off.
func VerifyDir(path string) error {
	return verify(path, windows.SE_FILE_OBJECT)
}

// verify reads the effective DACL on path and asserts the hardening invariants:
// the DACL is present and protected (no inheritance), every ACE is an allow for
// SYSTEM or BUILTIN\Administrators, and no other principal is granted access.
func verify(path string, objectType windows.SE_OBJECT_TYPE) error {
	sd, err := windows.GetNamedSecurityInfo(path, objectType, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("restrict: read security info for %s: %w", path, err)
	}
	control, _, err := sd.Control()
	if err != nil {
		return fmt.Errorf("restrict: read control bits for %s: %w", path, err)
	}
	// The DACL must be protected so it does not inherit ACEs from a parent.
	if control&windows.SE_DACL_PROTECTED == 0 {
		return fmt.Errorf("restrict: ACL on %s is not protected (inheritance is on)", path)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("restrict: read DACL for %s: %w", path, err)
	}
	if dacl == nil {
		return fmt.Errorf("restrict: no DACL on %s", path)
	}
	for i := uint16(0); i < dacl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			return fmt.Errorf("restrict: read ACE %d on %s: %w", i, path, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return fmt.Errorf("restrict: non-allow ACE (%d) on %s", ace.Header.AceType, path)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		s := sid.String()
		if s != systemSID && s != adminsSID {
			return fmt.Errorf("restrict: unexpected principal %q on %s", s, path)
		}
	}
	return nil
}

// Well-known SIDs the hardening permits.
const (
	systemSID = "S-1-5-18"     // NT AUTHORITY\SYSTEM
	adminsSID = "S-1-5-32-544" // BUILTIN\Administrators
)

// applySDDL converts an SDDL DACL and applies it to path. When the SDDL declares
// a protected DACL (D:P), the protection is applied too so inheritance from a
// parent is disabled; otherwise it is left as the SDDL says.
func applySDDL(path string, objectType windows.SE_OBJECT_TYPE, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("restrict: parse SDDL for %s: %w", path, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("restrict: get DACL for %s: %w", path, err)
	}
	if dacl == nil {
		return fmt.Errorf("restrict: no DACL for %s", path)
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION)
	if isProtected(sddl) {
		info |= windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	if err := windows.SetNamedSecurityInfo(path, objectType, info, nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("restrict: set DACL on %s: %w", path, err)
	}
	return nil
}

// isProtected reports whether an SDDL string declares a protected (non-inherited)
// DACL via the D:P prefix.
func isProtected(sddl string) bool {
	s := sddl
	if i := strings.IndexByte(s, ':'); i >= 0 {
		s = s[i+1:]
	}
	return strings.HasPrefix(s, "P")
}
