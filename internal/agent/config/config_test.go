package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validJSON() string {
	return `{
  "server_url": "https://dsc.contoso.local:8080",
  "log_level": "info",
  "log_max_mb": 10,
  "log_files": 5,
  "mof_retention": 3,
  "enrolment_timeout_hours": 72,
  "proxy": { "url": "", "bypass": ["<local>"], "credential_ref": "" },
  "policy": {
    "configuration_mode": "ApplyAndMonitor",
    "refresh_interval_minutes": 30,
    "consistency_interval_minutes": 15,
    "reboot_if_needed": false,
    "action_after_reboot": "ContinueConfiguration",
    "allow_module_overwrite": false,
    "max_download_mb": 500,
    "status_retention_days": 10
  }
}`
}

func TestParseValid(t *testing.T) {
	cfg, err := Parse([]byte(validJSON()))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.ServerURL != "https://dsc.contoso.local:8080" {
		t.Fatalf("ServerURL = %q", cfg.ServerURL)
	}
	if cfg.Policy.ConfigurationMode != ModeApplyAndMonitor {
		t.Fatalf("ConfigurationMode = %q", cfg.Policy.ConfigurationMode)
	}
	if cfg.Policy.RefreshIntervalMinutes != 30 || cfg.Policy.ConsistencyIntervalMinutes != 15 {
		t.Fatalf("intervals = %d/%d", cfg.Policy.RefreshIntervalMinutes, cfg.Policy.ConsistencyIntervalMinutes)
	}
}

func TestParseDefaultsApplied(t *testing.T) {
	cfg, err := Parse([]byte(`{"server_url":"https://x.example"}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.LogLevel != "info" || cfg.LogMaxMB != 10 || cfg.LogFiles != 5 {
		t.Fatalf("defaults not applied: %+v", cfg)
	}
	if cfg.Policy.RefreshIntervalMinutes != 30 || cfg.Policy.ConsistencyIntervalMinutes != 15 {
		t.Fatalf("policy defaults not applied: %+v", cfg.Policy)
	}
	if cfg.Policy.ConfigurationMode != ModeApplyAndMonitor {
		t.Fatalf("mode default = %q", cfg.Policy.ConfigurationMode)
	}
}

func TestParseRejectsUnknownKey(t *testing.T) {
	if _, err := Parse([]byte(`{"server_url":"https://x.example","bogus":1}`)); err == nil {
		t.Fatalf("Parse accepted an unknown key")
	}
}

func TestParseRejectsTrailingData(t *testing.T) {
	if _, err := Parse([]byte(`{"server_url":"https://x.example"} {}`)); err == nil {
		t.Fatalf("Parse accepted trailing data")
	}
}

func TestValidationTable(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*Config)
		wantErr bool
	}{
		{"valid", func(*Config) {}, false},
		{"missing server_url", func(c *Config) { c.ServerURL = "" }, true},
		{"server_url not https", func(c *Config) { c.ServerURL = "http://x.example" }, true},
		{"server_url no host", func(c *Config) { c.ServerURL = "https://" }, true},
		{"bad log level", func(c *Config) { c.LogLevel = "verbose" }, true},
		{"zero log_max_mb", func(c *Config) { c.LogMaxMB = 0 }, true},
		{"zero log_files", func(c *Config) { c.LogFiles = 0 }, true},
		{"zero mof_retention", func(c *Config) { c.MofRetention = 0 }, true},
		{"zero enrolment timeout", func(c *Config) { c.EnrolmentTimeoutHours = 0 }, true},
		{"bad proxy url", func(c *Config) { c.Proxy.URL = "ftp://p" }, true},
		{"proxy url ok", func(c *Config) { c.Proxy.URL = "http://proxy:8080" }, false},
		{"refresh below min", func(c *Config) { c.Policy.RefreshIntervalMinutes = 14 }, true},
		{"consistency below min", func(c *Config) { c.Policy.ConsistencyIntervalMinutes = 14 }, true},
		{"bad mode", func(c *Config) { c.Policy.ConfigurationMode = "ApplyAndBreak" }, true},
		{"bad action", func(c *Config) { c.Policy.ActionAfterReboot = "DoNothing" }, true},
		{"zero max download", func(c *Config) { c.Policy.MaxDownloadMB = 0 }, true},
		{"zero status retention", func(c *Config) { c.Policy.StatusRetentionDays = 0 }, true},
		{"ca file missing", func(c *Config) { c.ServerCAFile = filepath.Join(t.TempDir(), "nope.pem") }, true},
		{"ca file ok", func(c *Config) {
			p := filepath.Join(t.TempDir(), "ca.pem")
			os.WriteFile(p, []byte("x"), 0o600)
			c.ServerCAFile = p
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			cfg.ServerURL = "https://dsc.contoso.local:8080"
			tc.mutate(&cfg)
			err := cfg.Validate()
			if tc.wantErr && err == nil {
				t.Fatalf("Validate() = nil, want error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("Validate() = %v, want nil", err)
			}
		})
	}
}

func TestSaveAndLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	cfg := Default()
	cfg.ServerURL = "https://dsc.contoso.local:8080"
	if err := Save(path, cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.ServerURL != cfg.ServerURL {
		t.Fatalf("ServerURL = %q, want %q", got.ServerURL, cfg.ServerURL)
	}
	if got.Policy.RefreshIntervalMinutes != 30 {
		t.Fatalf("RefreshIntervalMinutes = %d", got.Policy.RefreshIntervalMinutes)
	}
}

func TestSaveReplacesExisting(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := Save(path, Default()); err != nil {
		t.Fatalf("Save#1: %v", err)
	}
	cfg := Default()
	cfg.ServerURL = "https://other.example"
	if err := Save(path, cfg); err != nil {
		t.Fatalf("Save#2 (overwrite): %v", err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.ServerURL != "https://other.example" {
		t.Fatalf("ServerURL = %q", got.ServerURL)
	}
}

func TestFileSHA256(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := Save(path, Default()); err != nil {
		t.Fatalf("Save: %v", err)
	}
	sum, err := FileSHA256(path)
	if err != nil {
		t.Fatalf("FileSHA256: %v", err)
	}
	if len(sum) != 64 {
		t.Fatalf("FileSHA256 len = %d, want 64", len(sum))
	}
	if !strings.HasPrefix(sum, "c") && !strings.Contains(sum, "0") {
		// nothing to assert beyond length/hex; just ensure no panic
		t.Logf("sum = %s", sum)
	}
}

func TestLoadMissing(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "nope.json")); !os.IsNotExist(err) {
		t.Fatalf("Load missing = %v, want NotExist", err)
	}
}
