package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/installer"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/lcm"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

func TestRestoreLCMForUninstallRestoresWhenPreviousRecorded(t *testing.T) {
	dir := t.TempDir()
	app := &App{ConfigPath: dir + "/config.json", Stdout: io.Discard, Stderr: io.Discard}
	fake := &fakeLCM{}
	app.LCM = func() lcm.Manager { return fake }

	// Persist previous LCM settings.
	prev := lcm.Settings{RefreshMode: "Pull", ConfigurationMode: "ApplyAndMonitor"}
	if err := app.stateStore().Update(func(s *state.State) error {
		s.LCMPrevious = &prev
		return nil
	}); err != nil {
		t.Fatalf("update state: %v", err)
	}

	if err := app.restoreLCMForUninstall(); err != nil {
		t.Fatalf("restoreLCMForUninstall: %v", err)
	}
	if fake.restored == nil || fake.restored.RefreshMode != "Pull" {
		t.Fatalf("Restore not called with the persisted settings: %+v", fake.restored)
	}
	// The recorded previous settings must be cleared after a successful restore.
	st, err := app.stateStore().Load()
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	if st.LCMPrevious != nil {
		t.Fatalf("LCMPrevious not cleared after restore: %+v", st.LCMPrevious)
	}
}

func TestRestoreLCMForUninstallNoOpWhenNothingRecorded(t *testing.T) {
	dir := t.TempDir()
	app := &App{ConfigPath: dir + "/config.json", Stdout: io.Discard, Stderr: io.Discard}
	fake := &fakeLCM{}
	app.LCM = func() lcm.Manager { return fake }

	if err := app.restoreLCMForUninstall(); err != nil {
		t.Fatalf("restoreLCMForUninstall with no previous must be a no-op: %v", err)
	}
	if fake.restored != nil {
		t.Fatalf("Restore should not be called when nothing is recorded: %+v", fake.restored)
	}
}

func TestRestoreLCMForUninstallPropagatesRestoreError(t *testing.T) {
	dir := t.TempDir()
	app := &App{ConfigPath: dir + "/config.json", Stdout: io.Discard, Stderr: io.Discard}
	prev := lcm.Settings{RefreshMode: "Pull"}
	if err := app.stateStore().Update(func(s *state.State) error {
		s.LCMPrevious = &prev
		return nil
	}); err != nil {
		t.Fatalf("update state: %v", err)
	}
	app.LCM = func() lcm.Manager { return &errLCM{} }

	if err := app.restoreLCMForUninstall(); err == nil {
		t.Fatalf("expected an error when restore fails")
	}
}

// errLCM fails Restore to exercise the error path of restoreLCMForUninstall.
type errLCM struct{}

func (e *errLCM) Read(ctx context.Context) (lcm.Settings, error)    { return lcm.Settings{}, nil }
func (e *errLCM) Neutralise(ctx context.Context, cert string) error { return nil }
func (e *errLCM) Clean(ctx context.Context, dir string) (lcm.Cleaned, error) {
	return lcm.Cleaned{}, nil
}
func (e *errLCM) Restore(ctx context.Context, prev lcm.Settings) error {
	return errors.New("restore failed")
}

var _ lcm.Manager = (*errLCM)(nil)

const testConfig = `{"server_url":"https://dsc.example:8080"}`

func writeFile(t *testing.T, path, text string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestInstallWithoutConfigChangesNothing: `dsc-agent install` never invents a
// server URL; without a valid config.json it does nothing and says which file.
func TestInstallWithoutConfigChangesNothing(t *testing.T) {
	dir := t.TempDir()
	ta := newTestApp(t, dir)
	installs := 0
	ta.App.Executable = func() (string, error) { return filepath.Join(dir, "dsc-agent.exe"), nil }
	ta.App.Install = func(installer.Options) error { installs++; return nil }
	check := func(name string) {
		t.Helper()
		before, _ := os.ReadDir(dir)
		if code := ta.Run([]string{"install"}); code != 1 || installs != 0 {
			t.Fatalf("%s: code = %d, installs = %d; want 1 and 0", name, code, installs)
		}
		if after, _ := os.ReadDir(dir); len(after) != len(before) {
			t.Fatalf("%s: files changed: %v", name, after)
		}
		if !strings.Contains(ta.stderr.String(), ta.ConfigPath) {
			t.Fatalf("%s: the message does not name the file: %s", name, ta.stderr)
		}
	}
	check("missing")
	writeFile(t, ta.ConfigPath, `{"server_url":""}`)
	check("invalid")
	writeFile(t, ta.ConfigPath, testConfig)
	if code := ta.Run([]string{"install"}); code != 0 || installs != 1 {
		t.Fatalf("valid config: code = %d, installs = %d", code, installs)
	}
}

// TestTemplateWithRegistrationKeyRefused: `config validate <path>` checks a template
// before it is installed; a registration key has no place in it.
func TestTemplateWithRegistrationKeyRefused(t *testing.T) {
	dir := t.TempDir()
	ta := newTestApp(t, dir)
	good := writeFile(t, filepath.Join(dir, "template.json"), testConfig)
	if code := ta.Run([]string{"config", "validate", good}); code != 0 {
		t.Fatalf("valid template: code = %d, stderr = %s", code, ta.stderr)
	}
	bad := writeFile(t, filepath.Join(dir, "with-key.json"), `{"server_url":"https://dsc.example:8080","registration_key":"s3cret"}`)
	if code := ta.Run([]string{"config", "validate", bad}); code != 1 {
		t.Fatalf("template with a registration key: code = %d, want 1", code)
	}
	if strings.Contains(ta.stderr.String(), "s3cret") {
		t.Fatalf("the key is printed: %s", ta.stderr)
	}
}

// TestUninstallStopsServiceBeforeRestoringLCM: the service must not act, nor write
// its state, while the LCM is restored.
func TestUninstallStopsServiceBeforeRestoringLCM(t *testing.T) {
	ta := newTestApp(t, t.TempDir())
	prev := pullLCM()
	if err := ta.stateStore().Update(func(s *state.State) error { s.LCMPrevious = &prev; return nil }); err != nil {
		t.Fatal(err)
	}
	var steps []string
	ta.App.Executable = func() (string, error) { return "dsc-agent.exe", nil }
	ta.App.StopService = func() error {
		if ta.lcm.restored != nil {
			t.Error("the LCM was restored while the service could run")
		}
		steps = append(steps, "stop")
		return nil
	}
	ta.App.Uninstall = func(installer.Options, bool) error {
		if ta.lcm.restored == nil {
			t.Error("the service was removed before the LCM was restored")
		}
		steps = append(steps, "remove")
		return nil
	}
	if code := ta.Run([]string{"uninstall"}); code != 0 || strings.Join(steps, ",") != "stop,remove" {
		t.Fatalf("code = %d, steps = %v, stderr = %s", code, steps, ta.stderr)
	}
	// A service that does not stop: nothing else happens.
	ta.lcm.restored, steps = nil, nil
	ta.App.StopService = func() error { return errors.New("does not stop") }
	if code := ta.Run([]string{"uninstall"}); code != 1 || ta.lcm.restored != nil || len(steps) != 0 {
		t.Fatalf("service still running: code = %d, restored = %v, steps = %v", code, ta.lcm.restored, steps)
	}
}
