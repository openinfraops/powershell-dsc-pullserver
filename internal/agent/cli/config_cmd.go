package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/config"
)

func (a *App) runConfig(args []string) int {
	if len(args) == 0 {
		a.usage()
		return 2
	}
	switch args[0] {
	case "show":
		return a.configShow()
	case "validate":
		if len(args) > 2 {
			fmt.Fprintln(a.Stderr, "usage: dsc-agent config validate [<path>]")
			return 2
		}
		return a.configValidate(append(args[1:], a.ConfigPath)[0])
	case "set":
		if len(args) < 3 {
			fmt.Fprintln(a.Stderr, "usage: dsc-agent config set <key> <value>")
			return 2
		}
		return a.configSet(args[1], strings.Join(args[2:], " "))
	default:
		a.usage()
		return 2
	}
}

// configShow prints the effective config and the enrolment state. The
// registration key is never part of the config, so nothing sensitive is shown.
func (a *App) configShow() int {
	cfg, err := loadOr(a.ConfigPath)
	if err != nil {
		a.errorf("config show: %v", err)
		return 1
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		a.errorf("config show: %v", err)
		return 1
	}
	fmt.Fprintln(a.Stdout, string(data))
	fmt.Fprintf(a.Stdout, "enrolment: %s\n", a.enrolmentStore().State())
	return 0
}

// configValidate checks the config at path: the one of the agent, or a template
// before it is installed.
func (a *App) configValidate(path string) int {
	if _, err := config.Load(path); err != nil {
		if os.IsNotExist(err) {
			a.errorf("config validate: no config at %s", path)
			return 1
		}
		a.errorf("config validate: %v", err)
		return 1
	}
	fmt.Fprintln(a.Stdout, "config valid")
	return 0
}

func (a *App) configSet(key, value string) int {
	cfg, err := loadOr(a.ConfigPath)
	if err != nil {
		a.errorf("config set: %v", err)
		return 1
	}
	if err := setConfigValue(&cfg, key, value); err != nil {
		a.errorf("config set: %v", err)
		return 1
	}
	if err := cfg.Validate(); err != nil {
		a.errorf("config set: %v", err)
		return 1
	}
	if err := config.Save(a.ConfigPath, cfg); err != nil {
		a.errorf("config set: %v", err)
		return 1
	}
	fmt.Fprintf(a.Stdout, "config %s = %s\n", key, value)
	return 0
}

// loadOr loads the config or returns the defaults when it does not yet exist.
func loadOr(path string) (config.Config, error) {
	cfg, err := config.Load(path)
	if os.IsNotExist(err) {
		return config.Default(), nil
	}
	return cfg, err
}

// setConfigValue applies a dot-notation key to cfg. Unknown keys are rejected.
func setConfigValue(cfg *config.Config, key, value string) error {
	switch key {
	case "server_url":
		cfg.ServerURL = value
	case "log_level":
		cfg.LogLevel = strings.ToLower(value)
	case "log_max_mb":
		return setInt(&cfg.LogMaxMB, key, value)
	case "log_files":
		return setInt(&cfg.LogFiles, key, value)
	case "mof_retention":
		return setInt(&cfg.MofRetention, key, value)
	case "enrolment_timeout_hours":
		return setInt(&cfg.EnrolmentTimeoutHours, key, value)
	case "proxy.url":
		cfg.Proxy.URL = value
	case "proxy.credential_ref":
		cfg.Proxy.CredentialRef = value
	case "proxy.bypass":
		if value == "" {
			cfg.Proxy.Bypass = nil
		} else {
			cfg.Proxy.Bypass = splitComma(value)
		}
	case "policy.configuration_mode":
		cfg.Policy.ConfigurationMode = value
	case "policy.refresh_interval_minutes":
		return setInt(&cfg.Policy.RefreshIntervalMinutes, key, value)
	case "policy.consistency_interval_minutes":
		return setInt(&cfg.Policy.ConsistencyIntervalMinutes, key, value)
	case "policy.reboot_if_needed":
		return setBool(&cfg.Policy.RebootIfNeeded, key, value)
	case "policy.action_after_reboot":
		cfg.Policy.ActionAfterReboot = value
	case "policy.allow_module_overwrite":
		return setBool(&cfg.Policy.AllowModuleOverwrite, key, value)
	case "policy.max_download_mb":
		return setInt(&cfg.Policy.MaxDownloadMB, key, value)
	case "policy.status_retention_days":
		return setInt(&cfg.Policy.StatusRetentionDays, key, value)
	default:
		return fmt.Errorf("unknown config key %q", key)
	}
	return nil
}

func setInt(dst *int, key, value string) error {
	n, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return fmt.Errorf("%s must be an integer, got %q", key, value)
	}
	*dst = n
	return nil
}

func setBool(dst *bool, key, value string) error {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "true", "1", "yes", "on":
		*dst = true
		return nil
	case "false", "0", "no", "off":
		*dst = false
		return nil
	default:
		return fmt.Errorf("%s must be true/false, got %q", key, value)
	}
}

func splitComma(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func (a *App) errorf(format string, args ...any) {
	fmt.Fprintf(a.Stderr, format+"\n", args...)
}
