package psrun

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/scripts"
)

// typeFileCmd returns a command that prints path verbatim, so the Runner can
// capture a deterministic script output. It is cross-platform: `cmd /C type` on
// Windows, `cat` elsewhere (the Linux job must compile and run the tests).
func typeFileCmd(ctx context.Context, path string) *exec.Cmd {
	if runtime.GOOS == "windows" {
		return exec.CommandContext(ctx, "cmd", "/C", "type", path)
	}
	return exec.CommandContext(ctx, "cat", path)
}

// fakeCmd returns a command head whose stdout is the given string, by writing it
// to a temp file and having the platform's type/cat print it verbatim (so JSON
// quotes are preserved). This lets the Runner capture a deterministic output.
func fakeCmd(stdout string) func(context.Context, string, ...string) *exec.Cmd {
	return func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
		f, _ := os.CreateTemp("", "psrun-fake-*.txt")
		f.WriteString(stdout)
		f.Close()
		return typeFileCmd(ctx, f.Name())
	}
}

func TestUnknownScript(t *testing.T) {
	r := New(0)
	_, err := r.Run(context.Background(), Script{Name: "nope"})
	if err == nil {
		t.Fatalf("Run(unknown) should fail")
	}
}

func TestArgNotAllowed(t *testing.T) {
	r := New(0)
	_, err := r.Run(context.Background(), Script{Name: "lcm", Args: []string{"--evil"}})
	var na *ErrArgNotAllowed
	if !errors.As(err, &na) {
		t.Fatalf("expected ErrArgNotAllowed, got %v", err)
	}
}

func TestAllowedArgPassesToScript(t *testing.T) {
	r := New(0)
	var captured []string
	r.SetCommand(func(ctx context.Context, _ string, args ...string) *exec.Cmd {
		captured = args
		// Run typeFileCmd (cmd /C type on Windows, cat elsewhere) that prints
		// the JSON verbatim.
		f, _ := os.CreateTemp("", "psrun-arg-*.txt")
		f.WriteString(`{"ConfigurationMode":"ApplyAndMonitor"}`)
		f.Close()
		return typeFileCmd(ctx, f.Name())
	})
	res, err := r.Run(context.Background(), Script{Name: "lcm", Args: []string{"get"}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Value["ConfigurationMode"] != "ApplyAndMonitor" {
		t.Fatalf("Value = %v", res.Value)
	}
	if len(captured) == 0 {
		t.Fatalf("no args captured")
	}
	joined := strings.Join(captured, " ")
	if !strings.Contains(joined, "-File") || !strings.Contains(joined, ".ps1") {
		t.Fatalf("args = %v, want -File <script.ps1>", captured)
	}
	if !strings.Contains(joined, "get") {
		t.Fatalf("args = %v, want 'get'", captured)
	}
}

func TestRunValidReportScript(t *testing.T) {
	r := New(0)
	r.SetCommand(fakeCmd(`{"Status":"OK"}`))
	res, err := r.Run(context.Background(), Script{Name: "report", Args: []string{"-Json"}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Value["Status"] != "OK" {
		t.Fatalf("Value = %v", res.Value)
	}
}

func TestNonJSONStdoutIsError(t *testing.T) {
	r := New(0)
	r.SetCommand(fakeCmd("not json at all"))
	_, err := r.Run(context.Background(), Script{Name: "report", Args: []string{"-Json"}})
	if err == nil {
		t.Fatalf("Run should fail on non-JSON stdout")
	}
	if !strings.Contains(err.Error(), "non-JSON") {
		t.Fatalf("err = %v", err)
	}
}

func TestEmptyStdoutIsError(t *testing.T) {
	r := New(0)
	r.SetCommand(fakeCmd(""))
	_, err := r.Run(context.Background(), Script{Name: "report", Args: []string{"-Json"}})
	if err == nil {
		t.Fatalf("Run should fail on empty stdout")
	}
}

// --- review S3: argument value validation ---

func TestValuePatternAcceptsAbsolutePath(t *testing.T) {
	meta, _ := scripts.Lookup("apply")
	if err := checkArgs(meta, []string{"-RunDir", `C:\ProgramData\DscAgent\work\run\abc`, "-Force"}); err != nil {
		t.Fatalf("valid path rejected: %v", err)
	}
}

func TestValuePatternRejectsShellValue(t *testing.T) {
	meta, _ := scripts.Lookup("apply")
	// A value with a shell metacharacter must be rejected (S3).
	if err := checkArgs(meta, []string{"-RunDir", "C:\\x;calc.exe"}); err == nil {
		t.Fatalf("value with ';' must be rejected")
	}
}

func TestValuePatternRejectsUnvalidatedPathForm(t *testing.T) {
	meta, _ := scripts.Lookup("apply")
	if err := checkArgs(meta, []string{"-RunDir", "relative\\path"}); err == nil {
		t.Fatalf("non-absolute path must be rejected")
	}
}

func TestValueSwitchRequiresValue(t *testing.T) {
	meta, _ := scripts.Lookup("apply")
	if err := checkArgs(meta, []string{"-RunDir"}); err == nil {
		t.Fatalf("a value switch with no value must be rejected")
	}
}

func TestBareValueRejectedWhenNotDeclared(t *testing.T) {
	meta, _ := scripts.Lookup("report")
	if err := checkArgs(meta, []string{"bogus"}); err == nil {
		t.Fatalf("an undeclared bare value must be rejected")
	}
}

func TestLcmBareActionStillAllowed(t *testing.T) {
	meta, _ := scripts.Lookup("lcm")
	if err := checkArgs(meta, []string{"get"}); err != nil {
		t.Fatalf("declared bare action 'get' must be allowed: %v", err)
	}
}

// --- review S2: scripts written to the protected directory ---

func TestScriptWrittenToProtectedDir(t *testing.T) {
	dir := t.TempDir()
	r := New(0)
	r.SetScriptDir(dir)
	r.SetCommand(fakeCmd(`{"Status":"OK"}`))
	if _, err := r.Run(context.Background(), Script{Name: "report", Args: []string{"-Json"}}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "report.ps1")); err != nil {
		t.Fatalf("script not written to protected dir: %v", err)
	}
}

func TestOnDiskHashMismatchIsIntegrityError(t *testing.T) {
	dir := t.TempDir()
	r := New(0)
	r.SetScriptDir(dir)
	// Write the correct script, then tamper with it on disk so the verify step
	// (re-read + re-hash) fails closed (S2).
	meta, _ := scripts.Lookup("report")
	data, err := scripts.Load("report")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	path := filepath.Join(dir, "report.ps1")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := os.WriteFile(path, append([]byte("tampered"), data...), 0o600); err != nil {
		t.Fatalf("tamper: %v", err)
	}
	if err := r.verifyOnDisk(meta.Name, path); err == nil {
		t.Fatalf("verifyOnDisk must fail on a tampered script")
	}
}
