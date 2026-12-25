// Package pstest lets Go tests execute the real embedded PowerShell scripts with
// the DSC stubs of test/agent-scripts. It is test support only.
package pstest

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/psrun"
)

// Shell returns the PowerShell of this platform: Windows PowerShell on Windows,
// pwsh elsewhere. Without it the test is skipped on a workstation, but fails when
// the variable CI is set: a CI job must never skip these tests silently.
func Shell(t *testing.T) string {
	t.Helper()
	name := "pwsh"
	if runtime.GOOS == "windows" {
		name = "powershell.exe"
	}
	path, err := exec.LookPath(name)
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("%s is required when CI is set: %v", name, err)
		}
		t.Skipf("%s not found", name)
	}
	return path
}

// Dir returns the directory test/agent-scripts.
func Dir(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate the source file")
	}
	return filepath.Dir(filepath.Dir(file))
}

// Bench is a psrun.Runner that executes the real scripts with the stubs.
type Bench struct {
	Runner *psrun.Runner
	// Env selects the behaviour of the stubs (see stubs.ps1). It can be changed
	// between two calls.
	Env map[string]string
}

// New returns a bench. The stubs keep the last DSC run in a directory of the test.
func New(t *testing.T) *Bench {
	t.Helper()
	shell := Shell(t)
	invoke := filepath.Join(Dir(t), "invoke.ps1")
	b := &Bench{Runner: psrun.New(2 * time.Minute), Env: map[string]string{"DSC_STUB_DIR": t.TempDir()}}
	b.Runner.SetScriptDir(t.TempDir())
	b.Runner.SetEnv(func() []string {
		env := os.Environ()
		for k, v := range b.Env {
			env = append(env, k+"="+v)
		}
		return env
	})
	// psrun runs "<shell> ... -File <script> <args>"; put invoke.ps1 in front of
	// the script and leave everything else as it is.
	b.Runner.SetCommand(func(ctx context.Context, _ string, args ...string) *exec.Cmd {
		var full []string
		for _, a := range args {
			full = append(full, a)
			if a == "-File" {
				full = append(full, invoke)
			}
		}
		return exec.CommandContext(ctx, shell, full...)
	})
	return b
}
