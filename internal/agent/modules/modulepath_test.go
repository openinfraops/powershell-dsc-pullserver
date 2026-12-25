package modules

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestModulePathRules(t *testing.T) {
	const all, home = `C:\Program Files\WindowsPowerShell\Modules`, `C:\Windows\system32\WindowsPowerShell\v1.0\Modules`
	for name, c := range map[string]struct {
		machine string
		want    []string
	}{
		"no value":                  {"", []string{all, home}},
		"both":                      {all + ";" + home, []string{all, home}},
		"other spelling":            {`c:/program files/windowspowershell/modules/;` + strings.ToUpper(home) + `\`, []string{`c:/program files/windowspowershell/modules/`, strings.ToUpper(home) + `\`}},
		"only the one of Windows":   {`D:\M; ` + home + ";", []string{all, `D:\M`, home}},
		"a list of the admin":       {`D:\M`, []string{`D:\M`}},
		"a list that has all users": {`D:\M;"` + all + `"`, []string{`D:\M`, all}},
	} {
		got := locations{allUsers: all, psHome: home, machine: c.machine}.modulePath()
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// TestReadyNeedsTheRootInTheModulePath: a directory that PowerShell does not read is
// refused, and a module that is only there does not count as present.
func TestReadyNeedsTheRootInTheModulePath(t *testing.T) {
	root, other := t.TempDir(), t.TempDir()
	in := NewInstaller(root, false)
	if _, err := in.Install("M", "1.0", makeZip(t, map[string]string{"M.psd1": ""}), ""); err != nil {
		t.Fatal(err)
	}
	in.ModulePath = func() ([]string, error) { return []string{other}, nil }
	if err := in.Ready(); err == nil || !strings.Contains(err.Error(), root) || !strings.Contains(err.Error(), "PSModulePath") {
		t.Fatalf("Ready = %v, want an error with the directory", err)
	}
	if in.Present("M", "1.0") {
		t.Fatal("a module that PowerShell cannot find is present")
	}
	if err := os.Rename(filepath.Join(root, "M"), filepath.Join(other, "M")); err != nil {
		t.Fatal(err)
	}
	if !in.Present("M", "1.0") {
		t.Fatal("a module in another directory of the path is not present")
	}
	in.ModulePath = func() ([]string, error) { return []string{other, root}, nil }
	if err := in.Ready(); err != nil {
		t.Fatalf("Ready = %v", err)
	}
	in.ModulePath = func() ([]string, error) { return nil, errors.New("access denied") }
	if err := in.Ready(); err == nil || in.Present("M", "1.0") {
		t.Fatalf("an unreadable path is accepted: %v", err)
	}
}
