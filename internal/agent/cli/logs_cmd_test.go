package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLogsCommandPrintsTail(t *testing.T) {
	dir := t.TempDir()
	// The log path derives from the config directory: <dir>/logs/agent.log.
	logPath := filepath.Join(dir, "logs", "agent.log")
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	content := "{\"time\":\"a\",\"level\":\"info\",\"message\":\"one\"}\n" +
		"{\"time\":\"b\",\"level\":\"info\",\"message\":\"two\"}\n" +
		"{\"time\":\"c\",\"level\":\"error\",\"message\":\"three\"}\n"
	if err := os.WriteFile(logPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	out := &bytes.Buffer{}
	errOut := &bytes.Buffer{}
	app := &App{Stdout: out, Stderr: errOut, ConfigPath: filepath.Join(dir, "config.json")}

	code := app.Run([]string{"logs", "--tail", "2"})
	if code != 0 {
		t.Fatalf("exit = %d, stderr = %s", code, errOut.String())
	}
	got := out.String()
	if !strings.Contains(got, "\"message\":\"two\"") || !strings.Contains(got, "\"message\":\"three\"") {
		t.Fatalf("output = %q, want the last two lines", got)
	}
	if strings.Contains(got, "\"message\":\"one\"") {
		t.Fatalf("output = %q, must not contain the first line", got)
	}
}

func TestLogsCommandDefaultTail(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "logs", "agent.log")
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(logPath, []byte("{\"time\":\"a\",\"level\":\"info\",\"message\":\"only\"}\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	out := &bytes.Buffer{}
	app := &App{Stdout: out, Stderr: &bytes.Buffer{}, ConfigPath: filepath.Join(dir, "config.json")}
	if code := app.Run([]string{"logs"}); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if !strings.Contains(out.String(), "\"message\":\"only\"") {
		t.Fatalf("output = %q", out.String())
	}
}

func TestLogsCommandRejectsBadTail(t *testing.T) {
	app := &App{Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, ConfigPath: filepath.Join(t.TempDir(), "config.json")}
	if code := app.Run([]string{"logs", "--tail", "abc"}); code == 0 {
		t.Fatalf("expected non-zero exit for a non-numeric --tail")
	}
}
