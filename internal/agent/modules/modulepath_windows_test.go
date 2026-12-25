//go:build windows

package modules

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestModulePathOfThisMachine compares the rules with the real Windows PowerShell, started
// with the PSModulePath of the machine like the service starts it. It writes nothing.
func TestModulePathOfThisMachine(t *testing.T) {
	l, err := readLocations()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(l.psHome+`\..\powershell.exe`, "-NoProfile", "-NonInteractive", "-Command", "$env:PSModulePath")
	for _, v := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(v), "PSMODULEPATH=") {
			cmd.Env = append(cmd.Env, v)
		}
	}
	if l.machine != "" {
		cmd.Env = append(cmd.Env, "PSModulePath="+l.machine)
	}
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("machine value: %s", l.machine)
	t.Logf("Windows PowerShell: %s", strings.TrimSpace(string(out)))
	real := strings.Split(strings.TrimSpace(string(out)), ";")
	for _, d := range l.modulePath() {
		if !containsDir(real, d) {
			t.Errorf("Windows PowerShell does not look in %s", d)
		}
	}
	in := NewSystemInstaller(false)
	if err := in.Ready(); err != nil {
		t.Errorf("Ready: %v", err)
	}
	if !containsDir(real, in.Root) {
		t.Errorf("the agent installs in %s, which Windows PowerShell does not read", in.Root)
	}
}
