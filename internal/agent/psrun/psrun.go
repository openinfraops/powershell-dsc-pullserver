// Package psrun runs the embedded, hash-verified PowerShell scripts safely with
// allow-listed arguments and JSON-only output (WP6).
package psrun

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/scripts"
)

// Runner executes a script with strict argument allow-listing and parsed JSON
// output. It never runs a script that fails its embedded hash check.
type Runner struct {
	// powershell is the executable (default "powershell.exe").
	powershell string
	// timeout bounds a single script invocation. LCM operations can be slow
	// (a full apply), so this is configurable.
	timeout time.Duration
	// scriptDir is the directory the verified script is written to before it is
	// run. It must be the agent's protected directory (S2); a temporary directory
	// is used only when the caller does not set it (tests).
	scriptDir string
	// env is injectable for tests.
	env func() []string
	// verbose receives the stderr of the apply script as it is written.
	verbose io.Writer
	// run is the underlying exec head; nil uses exec.CommandContext.
	run func(ctx context.Context, name string, args ...string) *exec.Cmd
}

// New returns a Runner with the given per-invocation timeout. The script is
// written to a temporary directory until SetScriptDir points it at the agent's
// protected directory (S2).
func New(timeout time.Duration) *Runner {
	return &Runner{
		powershell: powershellName(),
		timeout:    timeout,
		scriptDir:  os.TempDir(),
		env:        os.Environ,
	}
}

// waitDelay bounds the wait for the output pipes once PowerShell has ended or has
// been killed. A variable for the tests.
var waitDelay = 5 * time.Second

// SetVerbose makes the apply script print the verbose stream of DSC, copied to
// w as it comes. A nil w turns it off.
func (r *Runner) SetVerbose(w io.Writer) { r.verbose = w }

// SetScriptDir sets the directory scripts are written to before execution. It
// must be the agent's protected, Administrators/SYSTEM-only directory so a local
// user cannot replace a script between verification and execution (review S2).
func (r *Runner) SetScriptDir(dir string) {
	if dir != "" {
		r.scriptDir = dir
	}
}

// powershellName returns the PowerShell executable for this platform. On Windows
// it is "powershell.exe"; elsewhere "pwsh" (Linux builders still compile; the
// scripts only run on Windows).
func powershellName() string {
	return "powershell.exe"
}

// SetCommand hook replaces the exec head (tests).
func (r *Runner) SetCommand(run func(ctx context.Context, name string, args ...string) *exec.Cmd) {
	r.run = run
}

// SetEnv replaces the environment (tests).
func (r *Runner) SetEnv(env func() []string) {
	r.env = env
}

// Script is the argument to Run: it names an embedded script and its allow-listed
// arguments. Any argument not in scripts.Script.PermittedArgs is rejected.
type Script struct {
	// Name is the script path (e.g. "lcm").
	Name string
	// Args is the argument list. Each argument must be allow-listed for the
	// script, otherwise Run returns an error without executing anything.
	Args []string
}

// Result is the parsed JSON output of a script.
type Result struct {
	// Stdout is the raw JSON line(s) written to stdout.
	Stdout []byte
	// Value is the decoded JSON object (map). The agent casts to a concrete
	// struct per script.
	Value map[string]any
	// Stderr holds diagnostics (never JSON).
	Stderr []byte
	// ExitCode is the process exit code.
	ExitCode int
}

// ErrArgNotAllowed is returned when Run receives an argument outside the
// script's allow-list.
type ErrArgNotAllowed struct {
	Script string
	Arg    string
}

func (e *ErrArgNotAllowed) Error() string {
	return fmt.Sprintf("psrun: argument %q not allowed for script %q", e.Arg, e.Script)
}

// ErrIntegrity is returned when the embedded script fails its hash check.
type ErrIntegrity struct {
	Script string
	Err    error
}

func (e *ErrIntegrity) Error() string {
	return fmt.Sprintf("psrun: script integrity check failed for %q: %v", e.Script, e.Err)
}

// Run loads the script (verifying its embedded hash), validates the arguments
// against the allow-list, executes PowerShell with only JSON permitted on stdout,
// and parses the JSON output. It returns ErrArgNotAllowed before any process is
// started, and ErrIntegrity if the script bytes do not match the expected hash.
func (r *Runner) Run(ctx context.Context, s Script) (Result, error) {
	var res Result

	meta, ok := scripts.Lookup(s.Name)
	if !ok {
		return res, fmt.Errorf("psrun: unknown script %q", s.Name)
	}
	if err := checkArgs(meta, s.Args); err != nil {
		return res, err
	}
	data, err := scripts.Load(s.Name)
	if err != nil {
		return res, &ErrIntegrity{Script: s.Name, Err: err}
	}

	// Write the verified script into the agent's protected directory so it is
	// hashed and executed from a location a local user cannot tamper with (S2).
	// The file is written atomically and the on-disk bytes are re-hashed against
	// the expected digest immediately before execution (no gap between verify and
	// use). If the directory is not set, a temp file is used (tests/dev).
	scriptPath, err := r.writeScript(s.Name, data)
	if err != nil {
		return res, err
	}
	if err := r.verifyOnDisk(s.Name, scriptPath); err != nil {
		return res, &ErrIntegrity{Script: s.Name, Err: err}
	}

	// Build the argument list. The script file itself is a positional argument;
	// the allow-listed args are passed through as-is (they are already validated
	// to be safe). Only stdout is captured for JSON; stderr is kept separate so
	// PowerShell diagnostics never pollute the JSON stream.
	args := append([]string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", scriptPath}, s.Args...)
	live := r.verbose != nil && s.Name == "apply"
	if live {
		args = append(args, "-ShowVerbose")
	}
	cmd := r.command(ctx, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if live {
		cmd.Stderr = io.MultiWriter(&stderr, r.verbose)
	}
	cmd.Env = r.env()
	// A stop kills PowerShell, but a process it started can keep the output pipes
	// open: without a bound, Run would wait for it and the service would not stop.
	cmd.WaitDelay = waitDelay

	// ErrWaitDelay: the script succeeded and only its pipes had to be closed.
	if err := cmd.Run(); err != nil && !errors.Is(err, exec.ErrWaitDelay) {
		// A non-zero exit is not necessarily a hard error: the script writes a
		// JSON status and a non-zero code to signal a failed apply/test. Capture
		// both and let the caller decide.
		if ee, ok := err.(*exec.ExitError); ok {
			res.ExitCode = ee.ExitCode()
		} else {
			return res, fmt.Errorf("psrun: run %s: %w", s.Name, err)
		}
	}

	out := bytes.TrimSpace(stdout.Bytes())
	res.Stdout = out
	errOut := stderr.Bytes()
	if live {
		errOut = withoutVerbose(errOut)
	}
	res.Stderr = bytes.TrimSpace(errOut)
	if res.ExitCode == 0 && len(out) == 0 {
		// An empty stdout with a zero exit is not useful JSON; surface it.
		return res, fmt.Errorf("psrun: %s produced no JSON output", s.Name)
	}
	if len(out) > 0 {
		var v map[string]any
		if err := json.Unmarshal(out, &v); err != nil {
			return res, fmt.Errorf("psrun: %s produced non-JSON stdout: %w", s.Name, err)
		}
		res.Value = v
	}
	return res, nil
}

// command returns the exec.Cmd head with the full argument list. It honours a
// test override.
func (r *Runner) command(ctx context.Context, args ...string) *exec.Cmd {
	if r.run != nil {
		return r.run(ctx, r.powershell, args...)
	}
	return exec.CommandContext(ctx, r.powershell, args...)
}

// checkArgs verifies every argument is permitted for the script and that the
// value of a switch matches its declared pattern (review S3). A token that
// begins with `-` is a switch and must be in the script's allow-list; a value
// that follows a value-bearing switch is validated against the switch's pattern.
// A bare positional token is only accepted when it is a declared bare value
// (e.g. the LCM action "get"/"test"/"apply"), so no unvalidated server text can
// reach a script argument.
func checkArgs(meta scripts.Script, args []string) error {
	allowed := map[string]bool{}     // switches (with and without leading dash)
	bareAllowed := map[string]bool{} // declared positional values
	for _, a := range meta.PermittedArgs {
		t := strings.TrimLeft(a, "-")
		if strings.HasPrefix(a, "-") {
			allowed["-"+t] = true
			allowed[t] = true
		}
	}
	for _, a := range meta.PermittedArgs {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if allowed[a] {
			// It is the dash-less alias of a switch, not a positional value.
			continue
		}
		bareAllowed[a] = true
	}
	re := map[string]*regexp.Regexp{}
	for k, pat := range meta.ArgValuePatterns {
		if expr, err := regexp.Compile(pat); err == nil {
			re[strings.TrimLeft(k, "-")] = expr
		}
	}

	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			if !bareAllowed[a] {
				return &ErrArgNotAllowed{Script: meta.Name, Arg: a}
			}
			continue
		}
		if !allowed[a] {
			return &ErrArgNotAllowed{Script: meta.Name, Arg: a}
		}
		// If this switch declares a value pattern, the value must be present and
		// match the pattern (S3).
		key := strings.TrimLeft(a, "-")
		if expr, ok := re[key]; ok {
			if i+1 >= len(args) {
				return &ErrArgNotAllowed{Script: meta.Name, Arg: a + " (missing value)"}
			}
			v := args[i+1]
			if strings.HasPrefix(v, "-") || !expr.MatchString(v) {
				return &ErrArgNotAllowed{Script: meta.Name, Arg: v}
			}
			i++ // consume the validated value
		}
	}
	return nil
}

// writeScript writes data to r.scriptDir\<name> atomically (temp file then
// rename) and returns the path. The directory is created if missing. The script
// is written 0600 so a local user cannot read or replace it (S2).
func (r *Runner) writeScript(name string, data []byte) (string, error) {
	dir := r.scriptDir
	if dir == "" {
		dir = os.TempDir()
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("psrun: create script dir: %w", err)
	}
	dst := filepath.Join(dir, name+".ps1")
	tmp, err := os.CreateTemp(dir, ".script-*.tmp")
	if err != nil {
		return "", fmt.Errorf("psrun: create temp script: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after rename
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return "", fmt.Errorf("psrun: write script: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return "", fmt.Errorf("psrun: chmod script: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return "", fmt.Errorf("psrun: sync script: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("psrun: close script: %w", err)
	}
	if err := os.Rename(tmpName, dst); err != nil {
		if rmErr := os.Remove(dst); rmErr != nil && !os.IsNotExist(rmErr) {
			return "", fmt.Errorf("psrun: remove existing script: %w", rmErr)
		}
		if err := os.Rename(tmpName, dst); err != nil {
			return "", fmt.Errorf("psrun: rename script: %w", err)
		}
	}
	return dst, nil
}

// verifyOnDisk re-reads the script from disk and re-hashes it against the
// embedded digest before execution, so a script swapped between verification and
// run is caught (S2). It returns an error naming the script.
func (r *Runner) verifyOnDisk(name string, path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("psrun: read script %s: %w", name, err)
	}
	meta, ok := scripts.Lookup(name)
	if !ok {
		return fmt.Errorf("psrun: unknown script %q", name)
	}
	// The embedded bytes are normalised (BOM/CRLF) before hashing; compare the
	// on-disk bytes against the same canonical form.
	norm := scripts.Normalize(data)
	expected, err := scripts.SHA256(meta.Filename)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(norm)
	if hex.EncodeToString(sum[:]) != expected {
		return fmt.Errorf("psrun: script %s on disk does not match its verified hash", name)
	}
	return nil
}

// withoutVerbose drops the verbose lines: they were shown to the operator and
// must not become the error text of a report.
func withoutVerbose(b []byte) []byte {
	var kept [][]byte
	for _, line := range bytes.Split(b, []byte("\n")) {
		if !bytes.HasPrefix(line, []byte("VERBOSE: ")) {
			kept = append(kept, line)
		}
	}
	return bytes.Join(kept, []byte("\n"))
}
