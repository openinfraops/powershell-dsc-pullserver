package config

import (
	"fmt"
	"net/url"
	"os"
	"strings"
)

// Valid configuration modes and actions. These mirror the LCM/DSC values.
const (
	ModeApplyOnly           = "ApplyOnly"
	ModeApplyAndMonitor     = "ApplyAndMonitor"
	ModeApplyAndAutoCorrect = "ApplyAndAutoCorrect"

	ActionContinue = "ContinueConfiguration"
	ActionStop     = "StopConfiguration"
)

// minIntervalMinutes is the floor for both refresh and consistency intervals.
// VERIFY(WP1): the relation between the two LCM intervals; both are required to
// be at least 15 minutes with no imposed ratio.
const minIntervalMinutes = 15

// validLogLevels are the accepted log levels (error, warn, info, debug).
var validLogLevels = map[string]bool{
	"error": true,
	"warn":  true,
	"info":  true,
	"debug": true,
}

// validModes are the accepted configuration modes.
var validModes = map[string]bool{
	ModeApplyOnly:           true,
	ModeApplyAndMonitor:     true,
	ModeApplyAndAutoCorrect: true,
}

// validActions are the accepted post-reboot actions.
var validActions = map[string]bool{
	ActionContinue: true,
	ActionStop:     true,
}

// Validate checks the config against the brief's rules and returns the first
// problem found.
func (c Config) Validate() error {
	if err := validateServerURL(c.ServerURL); err != nil {
		return err
	}
	if !validLogLevels[strings.ToLower(c.LogLevel)] {
		return fmt.Errorf("log_level %q is not one of error, warn, info, debug", c.LogLevel)
	}
	if c.LogMaxMB <= 0 {
		return fmt.Errorf("log_max_mb must be > 0, got %d", c.LogMaxMB)
	}
	if c.LogFiles < 1 {
		return fmt.Errorf("log_files must be >= 1, got %d", c.LogFiles)
	}
	if c.MofRetention < 1 {
		return fmt.Errorf("mof_retention must be >= 1, got %d", c.MofRetention)
	}
	if c.EnrolmentTimeoutHours <= 0 {
		return fmt.Errorf("enrolment_timeout_hours must be > 0, got %d", c.EnrolmentTimeoutHours)
	}
	if err := validateProxy(c.Proxy); err != nil {
		return err
	}
	if err := validateCAFile(c.ServerCAFile); err != nil {
		return err
	}
	return c.Policy.Validate()
}

// validateCAFile checks that, when a server CA file is configured, it exists and
// is a readable file. An empty value means "use the system roots" and is not an
// error; a configured but unreadable file is (task T4).
func validateCAFile(path string) error {
	if path == "" {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("server_ca_file %q is not readable: %w", path, err)
	}
	if info.IsDir() {
		return fmt.Errorf("server_ca_file %q is a directory, want a PEM file", path)
	}
	return nil
}

// validateServerURL requires an https URL with a host.
func validateServerURL(raw string) error {
	if raw == "" {
		return fmt.Errorf("server_url is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("server_url %q is not a valid URL: %w", raw, err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("server_url %q must use https, got %q", raw, u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("server_url %q has no host", raw)
	}
	return nil
}

// validateProxy checks that, when set, the proxy URL is a parseable http(s) URL.
func validateProxy(p Proxy) error {
	if p.URL == "" {
		return nil
	}
	u, err := url.Parse(p.URL)
	if err != nil {
		return fmt.Errorf("proxy.url %q is not a valid URL: %w", p.URL, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("proxy.url %q must use http or https, got %q", p.URL, u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("proxy.url %q has no host", p.URL)
	}
	return nil
}

// Validate checks the policy fields and interval bounds.
func (p Policy) Validate() error {
	if !validModes[p.ConfigurationMode] {
		return fmt.Errorf("policy.configuration_mode %q is not one of ApplyOnly, ApplyAndMonitor, ApplyAndAutoCorrect", p.ConfigurationMode)
	}
	if p.RefreshIntervalMinutes < minIntervalMinutes {
		return fmt.Errorf("policy.refresh_interval_minutes must be >= %d, got %d", minIntervalMinutes, p.RefreshIntervalMinutes)
	}
	if p.ConsistencyIntervalMinutes < minIntervalMinutes {
		return fmt.Errorf("policy.consistency_interval_minutes must be >= %d, got %d", minIntervalMinutes, p.ConsistencyIntervalMinutes)
	}
	if !validActions[p.ActionAfterReboot] {
		return fmt.Errorf("policy.action_after_reboot %q is not one of ContinueConfiguration, StopConfiguration", p.ActionAfterReboot)
	}
	if p.MaxDownloadMB <= 0 {
		return fmt.Errorf("policy.max_download_mb must be > 0, got %d", p.MaxDownloadMB)
	}
	if p.StatusRetentionDays <= 0 {
		return fmt.Errorf("policy.status_retention_days must be > 0, got %d", p.StatusRetentionDays)
	}
	return nil
}
