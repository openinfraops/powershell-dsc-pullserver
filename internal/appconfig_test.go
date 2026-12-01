package internal

import (
	"os"
	"path/filepath"
	"testing"

	"go-dsc-pull/utils"
)

// resetConfigOverride resets the config override and the DSC_CONFIG environment
// variable to an empty state, to make the tests deterministic.
func resetConfigOverride(t *testing.T) {
	t.Helper()
	configFileOverride = ""
	os.Unsetenv("DSC_CONFIG")
}

// TestConfigFilePath_defaultResolvesToExeDir checks that, without an override,
// the relative path is resolved next to the executable (independent of the CWD).
func TestConfigFilePath_defaultResolvesToExeDir(t *testing.T) {
	resetConfigOverride(t)
	got, err := ConfigFilePath("config.json")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	exe, err := utils.ExePath()
	if err != nil {
		t.Fatalf("exe path: %v", err)
	}
	want := filepath.Join(filepath.Dir(exe), "config.json")
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// TestConfigFilePath_absoluteOverrideWins checks that an absolute override
// (--config) is used as-is.
func TestConfigFilePath_absoluteOverrideWins(t *testing.T) {
	resetConfigOverride(t)
	override := filepath.Join(t.TempDir(), "custom.json")
	configFileOverride = override
	got, err := ConfigFilePath("config.json")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != override {
		t.Fatalf("got %q, want %q", got, override)
	}
}

// TestConfigFilePath_relativeOverrideResolvesToExeDir checks that a relative
// override (--config) is resolved next to the executable.
func TestConfigFilePath_relativeOverrideResolvesToExeDir(t *testing.T) {
	resetConfigOverride(t)
	configFileOverride = "custom.json"
	got, err := ConfigFilePath("config.json")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	exe, err := utils.ExePath()
	if err != nil {
		t.Fatalf("exe path: %v", err)
	}
	want := filepath.Join(filepath.Dir(exe), "custom.json")
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// TestConfigFilePath_envOverride checks that the DSC_CONFIG environment
// variable is honored as an override.
func TestConfigFilePath_envOverride(t *testing.T) {
	resetConfigOverride(t)
	envPath := filepath.Join(t.TempDir(), "env.json")
	os.Setenv("DSC_CONFIG", envPath)
	defer os.Unsetenv("DSC_CONFIG")
	got, err := ConfigFilePath("config.json")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != envPath {
		t.Fatalf("got %q, want %q", got, envPath)
	}
}
