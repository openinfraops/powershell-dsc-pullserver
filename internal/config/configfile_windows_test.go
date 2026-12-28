//go:build windows

package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func dacl(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	list, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	// Only the entries and the protection count, not the flag that tells how they came.
	out, err := windows.NewSecurityDescriptor()
	if err != nil {
		t.Fatal(err)
	}
	if err := out.SetDACL(list, true, false); err != nil {
		t.Fatal(err)
	}
	if err := out.SetControl(windows.SE_DACL_PROTECTED, control&windows.SE_DACL_PROTECTED); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func TestUpdateConfigFile_KeepsTheAccessRights(t *testing.T) {
	for name, args := range map[string][]string{
		"inherited":            nil,
		"inherited and own":    {"/grant", "*S-1-5-19:R"},
		"restricted":           {"/inheritance:r", "/grant", "*S-1-5-32-544:F", "*S-1-5-18:F"},
		"restricted with copy": {"/inheritance:d", "/remove", "*S-1-5-18"},
	} {
		t.Run(name, func(t *testing.T) {
			path := configFile(t, `{}`)
			if args != nil {
				if out, err := exec.Command("icacls", append([]string{path}, args...)...).CombinedOutput(); err != nil {
					t.Fatalf("icacls: %v %s", err, out)
				}
			}
			before := dacl(t, path)
			old, _ := os.Stat(path)
			if err := UpdateConfigFile(set("new")); err != nil {
				t.Fatal(err)
			}
			if now, _ := os.Stat(path); os.SameFile(old, now) {
				t.Error("the file was written in place")
			}
			if after := dacl(t, path); after != before {
				t.Errorf("access rights\n got %s\nwant %s", after, before)
			}
			if left, _ := filepath.Glob(path + ".*"); len(left) != 0 {
				t.Errorf("temporary files left: %v", left)
			}
		})
	}
}
