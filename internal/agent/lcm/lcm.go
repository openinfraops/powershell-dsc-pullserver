// Package lcm reads the LCM settings, neutralises it and restores it (WP8).
//
// "Neutralising" the LCM turns off its own pull, check and report behaviour so
// that the dsc-agent is the only actor. Only the deployment does it, with
// "dsc-agent lcm neutralise"; the service only checks it (IsNeutral).
package lcm

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// Settings models the LCM settings the agent reads, saves and restores.
type Settings struct {
	// AgentId is the LCM's node id (a GUID). The agent must register with the
	// same id as the LCM so the server finds the same node record (brief 5).
	AgentId string `json:"agent_id,omitempty"`
	// NodeName is the node name the LCM reports (the machine host name).
	NodeName string `json:"node_name,omitempty"`
	// LCMVersion is the real LCM version, sent in the AgentInformation at
	// registration (never the agent version, WP4).
	LCMVersion string `json:"lcm_version,omitempty"`
	// CertificateID is the thumbprint of the certificate the LCM uses to decrypt
	// credentials. Neutralising replaces it with the certificate of the agent.
	CertificateID string `json:"certificate_id,omitempty"`
	// ConfigurationID is the legacy pull identifier.
	ConfigurationID string `json:"configuration_id,omitempty"`
	// ConfigurationMode is ApplyOnly / ApplyAndMonitor / ApplyAndAutoCorrect.
	ConfigurationMode string `json:"configuration_mode"`
	// RefreshMode is Push, Pull or Disabled. The LCM can return it in capitals.
	RefreshMode string `json:"refresh_mode"`
	// RefreshIntervalMinutes is the LCM refresh period.
	RefreshIntervalMinutes int `json:"refresh_interval_minutes,omitempty"`
	// ConsistencyIntervalMinutes is the LCM consistency-check period.
	ConsistencyIntervalMinutes int `json:"consistency_interval_minutes,omitempty"`
	// RebootNodeIfNeeded is whether the LCM reboots when a config requests it.
	RebootNodeIfNeeded bool `json:"reboot_node_if_needed,omitempty"`
	// ActionAfterReboot is ContinueConfiguration or StopConfiguration.
	ActionAfterReboot string `json:"action_after_reboot,omitempty"`
	// AllowModuleOverwrite lets the LCM replace modules it downloads.
	AllowModuleOverwrite bool `json:"allow_module_overwrite,omitempty"`
	// StatusRetentionTimeInDays retains the LCM status history.
	StatusRetentionTimeInDays int `json:"status_retention_time_in_days,omitempty"`
	// DownloadManagers, ModuleManagers and ReportManagers are the web servers the
	// LCM is registered with.
	DownloadManagers []WebManager `json:"download_managers,omitempty"`
	ModuleManagers   []WebManager `json:"module_managers,omitempty"`
	ReportManagers   []WebManager `json:"report_managers,omitempty"`
	// NotRestorable lists what the agent saw but cannot put back: file shares,
	// partial configurations, legacy download managers.
	NotRestorable []string `json:"not_restorable,omitempty"`
	// LCMState (Idle, Busy, PendingReboot, PendingConfiguration) and LCMStateDetail
	// are the state at the time of the read. They are not settings: they are never
	// saved with the previous settings.
	LCMState       string `json:"lcm_state,omitempty"`
	LCMStateDetail string `json:"lcm_state_detail,omitempty"`
}

// StateBusy is the LCMState while the LCM applies or tests a configuration.
const StateBusy = "Busy"

// WebManager is one ConfigurationRepositoryWeb, ResourceRepositoryWeb or
// ReportServerWeb block. The registration key cannot be read from the LCM.
type WebManager struct {
	Name                    string   `json:"name"`
	ServerURL               string   `json:"server_url"`
	ConfigurationNames      []string `json:"configuration_names,omitempty"`
	CertificateID           string   `json:"certificate_id,omitempty"`
	AllowUnsecureConnection bool     `json:"allow_unsecure_connection,omitempty"`
}

// Default returns the model with the LCM defaults that the config policy mirrors.
func Default() Settings {
	return Settings{
		ConfigurationMode:          "ApplyAndMonitor",
		RefreshMode:                "Pull",
		RefreshIntervalMinutes:     30,
		ConsistencyIntervalMinutes: 15,
		StatusRetentionTimeInDays:  10,
	}
}

// The neutral settings. They are constants of set-lcm-agent-mode.ps1 as well.
const (
	NeutralisedMode     = "ApplyOnly"
	NeutralRefreshMode  = "Push"
	NeutralRebootAction = "StopConfiguration"
	defaultRebootAction = "ContinueConfiguration"
)

// Manager reads and mutates the LCM settings. The real implementation runs
// PowerShell on Windows; a stub is compiled elsewhere.
type Manager interface {
	// Read returns the current LCM settings.
	Read(ctx context.Context) (Settings, error)
	// Neutralise makes the LCM inert and reads it back: a nil error means that the
	// LCM was seen neutral. certificateID is the certificate it decrypts credentials
	// with; when it is empty the LCM keeps its own. Nothing is done when the LCM is
	// already as wanted.
	Neutralise(ctx context.Context, certificateID string) error
	// Clean removes the pending configuration of a neutral LCM and moves its history
	// to backupDir. Current.mof is kept.
	Clean(ctx context.Context, backupDir string) (Cleaned, error)
	// Restore reapplies the settings captured before neutralising and reads them
	// back. It works even when the server is unreachable (brief 7.7).
	Restore(ctx context.Context, prev Settings) error
}

// Cleaned is what Clean did. Problems are escaped texts: a file that could not be
// moved does not stop the rest.
type Cleaned struct {
	PendingRemoved bool
	Moved          int
	Problems       []string
}

// IsNeutral reports whether the LCM does nothing by itself. It is strict: an empty
// value is not neutral, and neither is any manager the LCM still has.
func IsNeutral(s Settings) bool {
	return strings.EqualFold(s.RefreshMode, NeutralRefreshMode) &&
		strings.EqualFold(s.ConfigurationMode, NeutralisedMode) &&
		!s.RebootNodeIfNeeded &&
		strings.EqualFold(s.ActionAfterReboot, NeutralRebootAction) &&
		len(s.DownloadManagers) == 0 && len(s.ModuleManagers) == 0 &&
		len(s.ReportManagers) == 0 && len(s.NotRestorable) == 0
}

// UsesCertificate reports whether the LCM decrypts credentials with this certificate.
// An empty thumbprint asks for nothing.
func UsesCertificate(s Settings, certificateID string) bool {
	return certificateID == "" || strings.EqualFold(s.CertificateID, certificateID)
}

// NewManager returns the platform manager. protectedDir is the agent's protected
// directory: the scripts are written there before they run and the
// meta-configurations are compiled there, so a local user cannot replace them.
func NewManager(protectedDir string) Manager {
	return newPlatformManager(protectedDir)
}

// ErrUnsupported is returned when LCM management is not available on the
// current platform (e.g. the Linux stub).
var ErrUnsupported = fmt.Errorf("lcm: LCM management is not supported on this platform")

// scriptSettings is the JSON contract of get-lcm-settings.ps1 (output) and
// restore-lcm-mode.ps1 (settings file).
type scriptSettings struct {
	AgentId                    string
	NodeName                   string
	LCMVersion                 string
	CertificateID              string
	ConfigurationID            string
	ConfigurationMode          string
	RefreshMode                string
	RefreshIntervalMinutes     int
	ConsistencyIntervalMinutes int
	RebootNodeIfNeeded         bool
	ActionAfterReboot          string
	AllowModuleOverwrite       bool
	StatusRetentionTimeInDays  int
	DownloadManagers           []scriptManagerEntry
	ModuleManagers             []scriptManagerEntry
	ReportManagers             []scriptManagerEntry
	NotRestorable              []string
	LCMState                   string
	LCMStateDetail             string
}

type scriptManagerEntry struct {
	Name                    string
	ServerURL               string
	ConfigurationNames      []string
	CertificateID           string
	AllowUnsecureConnection bool
}

// settingsFromJSON converts the output of get-lcm-settings.ps1. A field of the
// wrong type is an error, and so are missing modes: the caller must never decide
// on invented settings.
func settingsFromJSON(v map[string]any) (Settings, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return Settings{}, err
	}
	var in scriptSettings
	if err := json.Unmarshal(raw, &in); err != nil {
		return Settings{}, fmt.Errorf("unexpected output: %w", err)
	}
	if in.RefreshMode == "" || in.ConfigurationMode == "" {
		return Settings{}, fmt.Errorf("the LCM gave no RefreshMode or ConfigurationMode")
	}
	return Settings{
		AgentId: in.AgentId, NodeName: in.NodeName, LCMVersion: in.LCMVersion,
		CertificateID: in.CertificateID, ConfigurationID: in.ConfigurationID,
		ConfigurationMode: in.ConfigurationMode, RefreshMode: in.RefreshMode,
		RefreshIntervalMinutes: in.RefreshIntervalMinutes, ConsistencyIntervalMinutes: in.ConsistencyIntervalMinutes,
		RebootNodeIfNeeded: in.RebootNodeIfNeeded, ActionAfterReboot: in.ActionAfterReboot,
		AllowModuleOverwrite: in.AllowModuleOverwrite, StatusRetentionTimeInDays: in.StatusRetentionTimeInDays,
		DownloadManagers: fromScript(in.DownloadManagers), ModuleManagers: fromScript(in.ModuleManagers),
		ReportManagers: fromScript(in.ReportManagers), NotRestorable: in.NotRestorable,
		LCMState: in.LCMState, LCMStateDetail: in.LCMStateDetail,
	}, nil
}

// settingsToJSON is the settings file of restore-lcm-mode.ps1.
func settingsToJSON(s Settings) ([]byte, error) {
	return json.Marshal(scriptSettings{
		CertificateID: s.CertificateID, ConfigurationID: s.ConfigurationID,
		ConfigurationMode:      canonical(s.ConfigurationMode, "ApplyOnly", "ApplyAndMonitor", "ApplyAndAutoCorrect", "MonitorOnly"),
		RefreshMode:            canonical(s.RefreshMode, "Push", "Pull", "Disabled"),
		RefreshIntervalMinutes: s.RefreshIntervalMinutes, ConsistencyIntervalMinutes: s.ConsistencyIntervalMinutes,
		RebootNodeIfNeeded:   s.RebootNodeIfNeeded,
		ActionAfterReboot:    canonical(rebootAction(s), defaultRebootAction, NeutralRebootAction),
		AllowModuleOverwrite: s.AllowModuleOverwrite, StatusRetentionTimeInDays: s.StatusRetentionTimeInDays,
		DownloadManagers: toScript(s.DownloadManagers), ModuleManagers: toScript(s.ModuleManagers),
		ReportManagers: toScript(s.ReportManagers),
	})
}

func fromScript(in []scriptManagerEntry) []WebManager {
	var out []WebManager
	for _, m := range in {
		out = append(out, WebManager(m))
	}
	return out
}

func toScript(in []WebManager) []scriptManagerEntry {
	out := []scriptManagerEntry{}
	for _, m := range in {
		out = append(out, scriptManagerEntry(m))
	}
	return out
}

// canonical returns the spelling of the schema for a value the LCM can return in
// another case (it prints PUSH). An unknown value is kept: the LCM refuses it.
func canonical(v string, known ...string) string {
	for _, k := range known {
		if strings.EqualFold(v, k) {
			return k
		}
	}
	return v
}

func rebootAction(s Settings) string {
	if s.ActionAfterReboot == "" {
		return defaultRebootAction
	}
	return s.ActionAfterReboot
}

// ValidMode reports whether mode is an accepted LCM configuration mode.
func ValidMode(mode string) bool {
	switch mode {
	case "ApplyOnly", "ApplyAndMonitor", "ApplyAndAutoCorrect":
		return true
	default:
		return false
	}
}
