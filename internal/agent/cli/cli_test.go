package cli

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/lcm"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/pendingkey"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// fakeProtector is a reversible transformer used so CLI tests do not rely on the
// real DPAPI. It encodes so the raw key never appears on disk.
type fakeProtector struct{}

func (fakeProtector) Protect(p []byte) ([]byte, error) {
	return []byte("enc:" + base64.StdEncoding.EncodeToString(p)), nil
}

func (fakeProtector) Unprotect(b []byte) ([]byte, error) {
	s := string(b)
	if !strings.HasPrefix(s, "enc:") {
		return nil, os.ErrInvalid
	}
	return base64.StdEncoding.DecodeString(strings.TrimPrefix(s, "enc:"))
}

// testApp builds an App with buffers, an injected fake pending-key store and a
// fake env/file functions.
type testApp struct {
	*App
	stdout  *bytes.Buffer
	stderr  *bytes.Buffer
	env     map[string]string
	removed []string
	lcm     *fakeLCM
}

func newTestApp(t *testing.T, dir string) *testApp {
	t.Helper()
	path := filepath.Join(dir, "config.json")
	ta := &testApp{
		stdout: &bytes.Buffer{},
		stderr: &bytes.Buffer{},
		env:    map[string]string{},
	}
	ta.App = &App{
		Stdout:     ta.stdout,
		Stderr:     ta.stderr,
		ConfigPath: path,
		Env:        func(k string) string { return ta.env[k] },
		SetEnv:     func(k string) error { delete(ta.env, k); return nil },
		ReadFile:   os.ReadFile,
		RemoveFile: func(p string) error { ta.removed = append(ta.removed, p); return os.Remove(p) },
	}
	ta.App.Enrolment = func() *pendingkey.Store {
		return pendingkey.NewStore(filepath.Join(dir, "pending-registration.key"), fakeProtector{}, time.Hour)
	}
	// Most commands need a neutral LCM; a test that wants another one replaces it.
	ta.lcm = &fakeLCM{s: neutralLCM()}
	ta.App.LCM = func() lcm.Manager { return ta.lcm }
	return ta
}

func TestVersion(t *testing.T) {
	ta := newTestApp(t, t.TempDir())
	if code := ta.Run([]string{"version"}); code != 0 {
		t.Fatalf("code = %d", code)
	}
	if !strings.Contains(ta.stdout.String(), "agent-v") {
		t.Fatalf("version output = %q", ta.stdout.String())
	}
}

func TestConfigShowAndSet(t *testing.T) {
	dir := t.TempDir()
	ta := newTestApp(t, dir)
	if code := ta.Run([]string{"config", "set", "server_url", "https://dsc.example:8080"}); code != 0 {
		t.Fatalf("set code = %d, stderr=%s", code, ta.stderr.String())
	}
	if code := ta.Run([]string{"config", "show"}); code != 0 {
		t.Fatalf("show code = %d", code)
	}
	out := ta.stdout.String()
	if !strings.Contains(out, "https://dsc.example:8080") {
		t.Fatalf("show output missing server_url: %s", out)
	}
	if !strings.Contains(out, "enrolment: none") {
		t.Fatalf("show output missing enrolment state: %s", out)
	}
}

func TestConfigSetRejectsInvalid(t *testing.T) {
	ta := newTestApp(t, t.TempDir())
	ta.Run([]string{"config", "set", "server_url", "https://dsc.example:8080"})
	if code := ta.Run([]string{"config", "set", "policy.refresh_interval_minutes", "5"}); code == 0 {
		t.Fatalf("set accepted an interval below the minimum")
	}
	if !strings.Contains(ta.stderr.String(), "must be") {
		t.Fatalf("expected a validation error, got %q", ta.stderr.String())
	}
}

func TestConfigValidate(t *testing.T) {
	ta := newTestApp(t, t.TempDir())
	if code := ta.Run([]string{"config", "validate"}); code == 0 {
		t.Fatalf("validate passed with no config file")
	}
	ta.Run([]string{"config", "set", "server_url", "https://dsc.example:8080"})
	if code := ta.Run([]string{"config", "validate"}); code != 0 {
		t.Fatalf("validate failed for valid config: %s", ta.stderr.String())
	}
}

func TestEnrollStoresKeyAsBlob(t *testing.T) {
	dir := t.TempDir()
	ta := newTestApp(t, dir)
	key := "supersecretregisterkey"
	ta.Stdin = strings.NewReader(key + "\n")
	if code := ta.Run([]string{"enroll"}); code != 0 {
		t.Fatalf("enroll code = %d, stderr=%s", code, ta.stderr.String())
	}
	blobPath := filepath.Join(dir, "pending-registration.key")
	onDisk, err := os.ReadFile(blobPath)
	if err != nil {
		t.Fatalf("read key blob: %v", err)
	}
	if bytes.Contains(onDisk, []byte(key)) || string(onDisk) == key {
		t.Fatalf("registration key appears in plaintext on disk")
	}
	if !bytes.HasPrefix(onDisk, []byte("enc:")) {
		t.Fatalf("on-disk key is not a protected blob")
	}
	// config show must not leak the key.
	ta.Run([]string{"config", "show"})
	if strings.Contains(ta.stdout.String(), key) {
		t.Fatalf("config show leaked the registration key")
	}
}

func TestEnrollKeyFileDeleted(t *testing.T) {
	dir := t.TempDir()
	ta := newTestApp(t, dir)
	keyFile := filepath.Join(dir, "one-shot.key")
	if err := os.WriteFile(keyFile, []byte("filebasedkey\n"), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	if code := ta.Run([]string{"enroll", "--key-file", keyFile}); code != 0 {
		t.Fatalf("enroll code = %d, stderr=%s", code, ta.stderr.String())
	}
	if _, err := os.Stat(keyFile); !os.IsNotExist(err) {
		t.Fatalf("one-shot key file was not deleted")
	}
	if len(ta.removed) == 0 || ta.removed[0] != keyFile {
		t.Fatalf("removeFile not called for key file, removed=%v", ta.removed)
	}
}

func TestEnrollEnvCleared(t *testing.T) {
	dir := t.TempDir()
	ta := newTestApp(t, dir)
	ta.env[envAgentKey] = "envkey123"
	if code := ta.Run([]string{"enroll"}); code != 0 {
		t.Fatalf("enroll code = %d", code)
	}
	if _, ok := ta.env[envAgentKey]; ok {
		t.Fatalf("DSC_AGENT_KEY was not cleared after reading")
	}
}

func TestEnrollCancel(t *testing.T) {
	dir := t.TempDir()
	ta := newTestApp(t, dir)
	ta.Stdin = strings.NewReader("somekey\n")
	ta.Run([]string{"enroll"})
	blobPath := filepath.Join(dir, "pending-registration.key")
	if _, err := os.Stat(blobPath); err != nil {
		t.Fatalf("key blob not created before cancel: %v", err)
	}
	if code := ta.Run([]string{"enroll", "--cancel"}); code != 0 {
		t.Fatalf("cancel code = %d", code)
	}
	if _, err := os.Stat(blobPath); !os.IsNotExist(err) {
		t.Fatalf("key blob still present after cancel")
	}
}

func TestStatus(t *testing.T) {
	ta := newTestApp(t, t.TempDir())
	store := state.NewStore(statePath(ta.ConfigPath))
	if err := store.Save(state.Default()); err != nil {
		t.Fatalf("save state: %v", err)
	}
	if code := ta.Run([]string{"status"}); code != 0 {
		t.Fatalf("status code = %d, stderr=%s", code, ta.stderr.String())
	}
	out := ta.stdout.String()
	if !strings.Contains(out, "enrollment: pending") {
		t.Fatalf("status output missing enrollment: %s", out)
	}
}

func TestStatusMissingState(t *testing.T) {
	ta := newTestApp(t, t.TempDir())
	if code := ta.Run([]string{"status"}); code != 0 {
		t.Fatalf("status with no state should succeed, code = %d", code)
	}
	if !strings.Contains(ta.stdout.String(), "enrollment: pending") {
		t.Fatalf("status default output missing enrollment: %s", ta.stdout.String())
	}
}

func TestEnrollNoKey(t *testing.T) {
	ta := newTestApp(t, t.TempDir())
	// empty stdin
	ta.Stdin = strings.NewReader("")
	if code := ta.Run([]string{"enroll"}); code != 1 {
		t.Fatalf("enroll with no key should fail, code = %d", code)
	}
}
