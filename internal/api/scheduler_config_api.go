package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/platform/buildinfo"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/platform/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/service"
	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"
)

const (
	schedulerTaskReportCleanup               = "report_cleanup"
	schedulerTaskReleaseCheck                = "release_check"
	schedulerTaskLogCleanup                  = "log_cleanup"
	schedulerTaskConfigurationRepoSync       = "configuration_repo_sync"
	schedulerTaskAgentPurge                  = "agent_purge"
	schedulerTaskConfigurationVersionCleanup = "configuration_version_cleanup"
	schedulerTaskEphemeralNodeCleanup        = "ephemeral_node_cleanup"
	schedulerTaskIndexMaintenance            = "index_maintenance"
	schedulerTaskDriftDetection              = "drift_detection"

	// maskedRepoPassword is the placeholder returned by the GET scheduler config
	// API in place of the real Git repository password. The secret is never
	// echoed, so it cannot leak through API responses, browser history,
	// reverse-proxy logs or a stored XSS in the console. The edit form echoes
	// this value back on save, and PUT interprets it (and an empty field) as
	// "keep the existing password".
	maskedRepoPassword = "********"
)

// maskRepoPassword returns a masked placeholder when a repository password is
// configured, and an empty string when it is not. The real value is never
// returned to clients.
func maskRepoPassword(password string) string {
	if password == "" {
		return ""
	}
	return maskedRepoPassword
}

// passwordPreservesExisting reports whether a submitted repository password
// means "keep the already-stored value" (an empty field, or the masked
// placeholder that the edit form sends back after a GET) rather than a new
// secret to persist.
func passwordPreservesExisting(submitted string) bool {
	return submitted == "" || submitted == maskedRepoPassword
}

func schedulerDisplayName(taskName string) string {
	switch taskName {
	case schedulerTaskReportCleanup:
		return "Report cleanup"
	case schedulerTaskReleaseCheck:
		return "Release check"
	case schedulerTaskLogCleanup:
		return "Log rotate"
	case schedulerTaskConfigurationRepoSync:
		return "Configuration repository sync"
	case schedulerTaskAgentPurge:
		return "Agent trash purge"
	case schedulerTaskConfigurationVersionCleanup:
		return "Configuration version retention"
	case schedulerTaskEphemeralNodeCleanup:
		return "Ephemeral node cleanup"
	case schedulerTaskIndexMaintenance:
		return "Index maintenance"
	case schedulerTaskDriftDetection:
		return "Drift detection"
	default:
		return taskName
	}
}

func schedulerNextRunFromConfig(dbConn *sql.DB, taskName string) *time.Time {
	now := time.Now().UTC()
	switch taskName {
	case schedulerTaskReportCleanup:
		if !config.Current.DSCPullServer.EnableReportAutoCleanup {
			return nil
		}
		mins := config.Current.DSCPullServer.ReportCleanupIntervalMins
		if mins <= 0 {
			mins = 1440
		}
		n := now.Add(time.Duration(mins) * time.Minute)
		return &n
	case schedulerTaskReleaseCheck:
		if !config.Current.DSCPullServer.EnableReleaseCheck {
			return nil
		}
		mins := config.Current.DSCPullServer.ReleaseCheckIntervalMins
		if mins <= 0 {
			mins = 1440
		}
		n := now.Add(time.Duration(mins) * time.Minute)
		return &n
	case schedulerTaskLogCleanup:
		if !config.Current.DSCPullServer.EnableLogRotation {
			return nil
		}
		n := now.Add(time.Hour)
		return &n
	case schedulerTaskConfigurationRepoSync:
		settings, err := store.GetConfigurationRepoSettings(dbConn)
		if err != nil || !settings.Enabled {
			return nil
		}
		mins := settings.SyncIntervalMins
		if mins <= 0 {
			mins = 60
		}
		n := now.Add(time.Duration(mins) * time.Minute)
		return &n
	case schedulerTaskAgentPurge:
		if !config.Current.DSCPullServer.EnableAgentPurge {
			return nil
		}
		mins := config.Current.DSCPullServer.AgentPurgeIntervalMins
		if mins <= 0 {
			mins = 1440
		}
		n := now.Add(time.Duration(mins) * time.Minute)
		return &n
	case schedulerTaskConfigurationVersionCleanup:
		if !config.Current.DSCPullServer.EnableConfigurationVersionCleanup {
			return nil
		}
		mins := config.Current.DSCPullServer.ConfigurationVersionCleanupIntervalMins
		if mins <= 0 {
			mins = 1440
		}
		n := now.Add(time.Duration(mins) * time.Minute)
		return &n
	case schedulerTaskEphemeralNodeCleanup:
		if !config.Current.DSCPullServer.EnableEphemeralNodeCleanup {
			return nil
		}
		mins := config.Current.DSCPullServer.EphemeralNodeCleanupIntervalMins
		if mins <= 0 {
			mins = 1440
		}
		n := now.Add(time.Duration(mins) * time.Minute)
		return &n
	case schedulerTaskIndexMaintenance:
		if !config.Current.DSCPullServer.EnableIndexMaintenance {
			return nil
		}
		mins := config.Current.DSCPullServer.IndexMaintenanceIntervalMins
		if mins <= 0 {
			mins = 1440
		}
		n := now.Add(time.Duration(mins) * time.Minute)
		return &n
	case schedulerTaskDriftDetection:
		// Drift detection is configured in the database (dsc_settings, shared
		// across nodes) with config.json as fallback, so resolve the effective
		// config the same way the drift task does.
		settings, err := store.GetDscSettings(dbConn)
		if err != nil {
			return nil
		}
		driftCfg := store.ResolveDriftConfig(settings, config.Current.DSCPullServer)
		if !driftCfg.Enabled {
			return nil
		}
		interval := driftCfg.Interval
		if interval <= 0 {
			interval = store.DefaultDriftDetectionInterval
		}
		n := now.Add(interval)
		return &n
	default:
		return nil
	}
}

type SchedulerConfigDTO struct {
	EnableReportAutoCleanup                 bool   `json:"enable_report_auto_cleanup"`
	ReportRetentionDays                     int    `json:"report_retention_days"`
	ReportCleanupIntervalMins               int    `json:"report_cleanup_interval_mins"`
	EnableReleaseCheck                      bool   `json:"enable_release_check"`
	ReleaseCheckIntervalMins                int    `json:"release_check_interval_mins"`
	EnableLogRotation                       bool   `json:"enable_log_rotation"`
	LogRotateMaxSizeMB                      int    `json:"log_rotate_max_size_mb"`
	LogRotateMaxBackups                     int    `json:"log_rotate_max_backups"`
	LogRotateMaxAgeDays                     int    `json:"log_rotate_max_age_days"`
	EnableConfigurationRepoSync             bool   `json:"enable_configuration_repo_sync"`
	ConfigurationRepoSyncIntervalMins       int    `json:"configuration_repo_sync_interval_mins"`
	ConfigurationRepoURL                    string `json:"configuration_repo_url"`
	ConfigurationRepoBranch                 string `json:"configuration_repo_branch"`
	ConfigurationRepoDirectory              string `json:"configuration_repo_directory"`
	ConfigurationCompilerScript             string `json:"configuration_compiler_script"`
	ConfigurationPowerShellExecutable       string `json:"configuration_powershell_executable"`
	ConfigurationRepoUsername               string `json:"configuration_repo_username"`
	ConfigurationRepoPassword               string `json:"configuration_repo_password"`
	CompileOnNodeRegistration               bool   `json:"compile_configuration_on_node_registration"`
	EnableAgentPurge                        bool   `json:"enable_agent_purge"`
	AgentPurgeRetentionDays                 int    `json:"agent_purge_retention_days"`
	AgentPurgeIntervalMins                  int    `json:"agent_purge_interval_mins"`
	EnableConfigurationVersionCleanup       bool   `json:"enable_configuration_version_cleanup"`
	ConfigurationVersionMaxKeep             int    `json:"configuration_version_max_keep"`
	ConfigurationVersionCleanupIntervalMins int    `json:"configuration_version_cleanup_interval_mins"`
	EnableEphemeralNodeCleanup              bool   `json:"enable_ephemeral_node_cleanup"`
	EphemeralNodeInactiveDays               int    `json:"ephemeral_node_inactive_days"`
	EphemeralNodeCleanupIntervalMins        int    `json:"ephemeral_node_cleanup_interval_mins"`
	EnableIndexMaintenance                  bool   `json:"enable_index_maintenance"`
	IndexMaintenanceIntervalMins            int    `json:"index_maintenance_interval_mins"`
	IndexMaintenanceVacuum                  bool   `json:"index_maintenance_vacuum"`
}

func resolveConfigPath() (string, error) {
	return config.ConfigFilePath("config.json")
}

// schedulerEnabledFromConfig reports whether a scheduled task is enabled under
// the current server configuration. It mirrors schedulerNextRunFromConfig so
// the Scheduler page can show the enabled state without exposing the scheduler
// configuration (which may contain secrets) to non-admin users.
func schedulerEnabledFromConfig(dbConn *sql.DB, taskName string) bool {
	switch taskName {
	case schedulerTaskReportCleanup:
		return config.Current.DSCPullServer.EnableReportAutoCleanup
	case schedulerTaskReleaseCheck:
		return config.Current.DSCPullServer.EnableReleaseCheck
	case schedulerTaskLogCleanup:
		return config.Current.DSCPullServer.EnableLogRotation
	case schedulerTaskConfigurationRepoSync:
		settings, err := store.GetConfigurationRepoSettings(dbConn)
		return err == nil && settings.Enabled
	case schedulerTaskAgentPurge:
		return config.Current.DSCPullServer.EnableAgentPurge
	case schedulerTaskConfigurationVersionCleanup:
		return config.Current.DSCPullServer.EnableConfigurationVersionCleanup
	case schedulerTaskEphemeralNodeCleanup:
		return config.Current.DSCPullServer.EnableEphemeralNodeCleanup
	case schedulerTaskIndexMaintenance:
		return config.Current.DSCPullServer.EnableIndexMaintenance
	case schedulerTaskDriftDetection:
		settings, err := store.GetDscSettings(dbConn)
		if err != nil {
			return false
		}
		return store.ResolveDriftConfig(settings, config.Current.DSCPullServer).Enabled
	default:
		return true
	}
}

func schedulerActorEmail(r *http.Request, database *sql.DB) string {
	// Resolve the actor from the request context, handling both the JWT subject
	// (string) and the API-token user id (int64) so manual scheduler runs
	// triggered by an API token are attributed to the token owner instead of "?".
	return currentUserEmail(r, database)
}

// schedulerConfigFlow carries the request context for the scheduler config
// read/write handler so the GET and PUT bodies can be decomposed into focused
// steps (F23: pure extraction, no logic change).
type schedulerConfigFlow struct {
	w  http.ResponseWriter
	r  *http.Request
	db *sql.DB
}

// handleGet writes the current scheduler configuration.
func (f *schedulerConfigFlow) handleGet() {
	cfg := config.Current
	if cfg == nil {
		f.w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(f.w).Encode(map[string]string{"error": "Failed to load config"})
		return
	}
	enableLogRotation := cfg.DSCPullServer.EnableLogRotation
	logRotateMaxSizeMB := cfg.DSCPullServer.LogRotateMaxSizeMB
	logRotateMaxBackups := cfg.DSCPullServer.LogRotateMaxBackups
	logRotateMaxAgeDays := cfg.DSCPullServer.LogRotateMaxAgeDays
	if !enableLogRotation && logRotateMaxSizeMB == 0 && logRotateMaxBackups == 0 && logRotateMaxAgeDays == 0 {
		enableLogRotation = true
		logRotateMaxSizeMB = 10
		logRotateMaxBackups = 5
		logRotateMaxAgeDays = 30
	}
	repoSettings, err := store.GetConfigurationRepoSettings(f.db)
	if err != nil {
		http.Error(f.w, "Failed to load configuration repository settings", http.StatusInternalServerError)
		return
	}
	_ = json.NewEncoder(f.w).Encode(SchedulerConfigDTO{
		EnableReportAutoCleanup:                 cfg.DSCPullServer.EnableReportAutoCleanup,
		ReportRetentionDays:                     cfg.DSCPullServer.ReportRetentionDays,
		ReportCleanupIntervalMins:               cfg.DSCPullServer.ReportCleanupIntervalMins,
		EnableReleaseCheck:                      cfg.DSCPullServer.EnableReleaseCheck,
		ReleaseCheckIntervalMins:                cfg.DSCPullServer.ReleaseCheckIntervalMins,
		EnableLogRotation:                       enableLogRotation,
		LogRotateMaxSizeMB:                      logRotateMaxSizeMB,
		LogRotateMaxBackups:                     logRotateMaxBackups,
		LogRotateMaxAgeDays:                     logRotateMaxAgeDays,
		EnableConfigurationRepoSync:             repoSettings.Enabled,
		ConfigurationRepoSyncIntervalMins:       repoSettings.SyncIntervalMins,
		ConfigurationRepoURL:                    repoSettings.URL,
		ConfigurationRepoBranch:                 repoSettings.Branch,
		ConfigurationRepoDirectory:              repoSettings.Directory,
		ConfigurationCompilerScript:             repoSettings.CompilerScript,
		ConfigurationPowerShellExecutable:       repoSettings.PowerShellExecutable,
		ConfigurationRepoUsername:               repoSettings.RepositoryUsername,
		ConfigurationRepoPassword:               maskRepoPassword(repoSettings.RepositoryPassword),
		CompileOnNodeRegistration:               repoSettings.CompileOnNodeRegistration,
		EnableAgentPurge:                        cfg.DSCPullServer.EnableAgentPurge,
		AgentPurgeRetentionDays:                 cfg.DSCPullServer.AgentPurgeRetentionDays,
		AgentPurgeIntervalMins:                  cfg.DSCPullServer.AgentPurgeIntervalMins,
		EnableConfigurationVersionCleanup:       cfg.DSCPullServer.EnableConfigurationVersionCleanup,
		ConfigurationVersionMaxKeep:             cfg.DSCPullServer.ConfigurationVersionMaxKeep,
		ConfigurationVersionCleanupIntervalMins: cfg.DSCPullServer.ConfigurationVersionCleanupIntervalMins,
		EnableEphemeralNodeCleanup:              cfg.DSCPullServer.EnableEphemeralNodeCleanup,
		EphemeralNodeInactiveDays:               cfg.DSCPullServer.EphemeralNodeInactiveDays,
		EphemeralNodeCleanupIntervalMins:        cfg.DSCPullServer.EphemeralNodeCleanupIntervalMins,
		EnableIndexMaintenance:                  cfg.DSCPullServer.EnableIndexMaintenance,
		IndexMaintenanceIntervalMins:            cfg.DSCPullServer.IndexMaintenanceIntervalMins,
		IndexMaintenanceVacuum:                  cfg.DSCPullServer.IndexMaintenanceVacuum,
	})
}

// handlePut decodes, validates and applies the scheduler configuration update.
func (f *schedulerConfigFlow) handlePut() {
	req, ok := f.decodePut()
	if !ok {
		return
	}
	if !f.validatePut(&req) {
		return
	}
	if !f.writeConfigFile(&req) {
		return
	}
	if !f.saveRepoSettings(&req) {
		return
	}
	f.hotReload(&req)
	f.auditUpdate(&req)
	f.w.WriteHeader(http.StatusNoContent)
}

// decodePut decodes the JSON body. It writes a response and returns false on a
// malformed body.
func (f *schedulerConfigFlow) decodePut() (SchedulerConfigDTO, bool) {
	var req SchedulerConfigDTO
	if err := json.NewDecoder(f.r.Body).Decode(&req); err != nil {
		f.w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(f.w).Encode(map[string]string{"error": "Invalid JSON"})
		return req, false
	}
	return req, true
}

// validatePut validates every supplied knob. It writes a response and returns
// false on the first invalid value.
func (f *schedulerConfigFlow) validatePut(req *SchedulerConfigDTO) bool {
	if req.ReportRetentionDays <= 0 {
		f.w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(f.w).Encode(map[string]string{"error": "report_retention_days must be > 0"})
		return false
	}
	if req.ReportCleanupIntervalMins <= 0 {
		f.w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(f.w).Encode(map[string]string{"error": "report_cleanup_interval_mins must be > 0"})
		return false
	}
	if req.ReleaseCheckIntervalMins <= 0 {
		f.w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(f.w).Encode(map[string]string{"error": "release_check_interval_mins must be > 0"})
		return false
	}
	if req.LogRotateMaxSizeMB <= 0 {
		f.w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(f.w).Encode(map[string]string{"error": "log_rotate_max_size_mb must be > 0"})
		return false
	}
	if req.LogRotateMaxBackups <= 0 {
		f.w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(f.w).Encode(map[string]string{"error": "log_rotate_max_backups must be > 0"})
		return false
	}
	if req.LogRotateMaxAgeDays <= 0 {
		f.w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(f.w).Encode(map[string]string{"error": "log_rotate_max_age_days must be > 0"})
		return false
	}
	if req.EnableConfigurationRepoSync && req.ConfigurationRepoSyncIntervalMins <= 0 {
		f.w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(f.w).Encode(map[string]string{"error": "configuration_repo_sync_interval_mins must be > 0"})
		return false
	}
	if (req.EnableConfigurationRepoSync || req.CompileOnNodeRegistration) && (req.ConfigurationRepoURL == "" || req.ConfigurationRepoDirectory == "" || req.ConfigurationCompilerScript == "") {
		f.w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(f.w).Encode(map[string]string{"error": "configuration repository URL, directory, and compiler script are required"})
		return false
	}
	// Enforce the transport boundary: only HTTPS is allowed for the
	// repository (credentials are sent to the host and the fetched content is
	// trusted). Reject an HTTP/non-HTTPS URL at save time so the insecure
	// configuration can never be persisted.
	if req.ConfigurationRepoURL != "" {
		if err := service.ValidateConfigurationRepoURL(req.ConfigurationRepoURL); err != nil {
			f.w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(f.w).Encode(map[string]string{"error": err.Error()})
			return false
		}
	}
	if req.EnableAgentPurge && req.AgentPurgeRetentionDays <= 0 {
		f.w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(f.w).Encode(map[string]string{"error": "agent_purge_retention_days must be > 0 when agent purge is enabled"})
		return false
	}
	if req.EnableAgentPurge && req.AgentPurgeIntervalMins <= 0 {
		f.w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(f.w).Encode(map[string]string{"error": "agent_purge_interval_mins must be > 0 when agent purge is enabled"})
		return false
	}
	if req.EnableConfigurationVersionCleanup && req.ConfigurationVersionMaxKeep < 1 {
		f.w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(f.w).Encode(map[string]string{"error": "configuration_version_max_keep must be >= 1 when configuration version cleanup is enabled"})
		return false
	}
	if req.EnableConfigurationVersionCleanup && req.ConfigurationVersionCleanupIntervalMins <= 0 {
		f.w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(f.w).Encode(map[string]string{"error": "configuration_version_cleanup_interval_mins must be > 0 when configuration version cleanup is enabled"})
		return false
	}
	if req.EnableIndexMaintenance && req.IndexMaintenanceIntervalMins <= 0 {
		f.w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(f.w).Encode(map[string]string{"error": "index_maintenance_interval_mins must be > 0 when index maintenance is enabled"})
		return false
	}
	if req.EnableEphemeralNodeCleanup && req.EphemeralNodeInactiveDays <= 0 {
		f.w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(f.w).Encode(map[string]string{"error": "ephemeral_node_inactive_days must be > 0 when ephemeral node cleanup is enabled"})
		return false
	}
	if req.EnableEphemeralNodeCleanup && req.EphemeralNodeCleanupIntervalMins <= 0 {
		f.w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(f.w).Encode(map[string]string{"error": "ephemeral_node_cleanup_interval_mins must be > 0 when ephemeral node cleanup is enabled"})
		return false
	}
	return true
}

// writeConfigFile merges the scheduler knobs into the dsc_pullserver section of
// config.json and writes it back with 0600 permissions.
func (f *schedulerConfigFlow) writeConfigFile(req *SchedulerConfigDTO) bool {
	configPath, err := resolveConfigPath()
	if err != nil {
		f.w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(f.w).Encode(map[string]string{"error": "Failed to resolve config path"})
		return false
	}

	fileData, err := os.ReadFile(configPath)
	if err != nil {
		f.w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(f.w).Encode(map[string]string{"error": "Failed to read config file"})
		return false
	}

	var fullConfig map[string]interface{}
	if err := json.Unmarshal(fileData, &fullConfig); err != nil {
		f.w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(f.w).Encode(map[string]string{"error": "Failed to decode config"})
		return false
	}

	dscPullRaw, ok := fullConfig["dsc_pullserver"].(map[string]interface{})
	if !ok {
		dscPullRaw = map[string]interface{}{}
	}
	dscPullRaw["enable_report_auto_cleanup"] = req.EnableReportAutoCleanup
	dscPullRaw["report_retention_days"] = req.ReportRetentionDays
	dscPullRaw["report_cleanup_interval_mins"] = req.ReportCleanupIntervalMins
	dscPullRaw["enable_release_check"] = req.EnableReleaseCheck
	dscPullRaw["release_check_interval_mins"] = req.ReleaseCheckIntervalMins
	dscPullRaw["enable_log_rotation"] = req.EnableLogRotation
	dscPullRaw["log_rotate_max_size_mb"] = req.LogRotateMaxSizeMB
	dscPullRaw["log_rotate_max_backups"] = req.LogRotateMaxBackups
	dscPullRaw["log_rotate_max_age_days"] = req.LogRotateMaxAgeDays
	dscPullRaw["enable_agent_purge"] = req.EnableAgentPurge
	dscPullRaw["agent_purge_retention_days"] = req.AgentPurgeRetentionDays
	dscPullRaw["agent_purge_interval_mins"] = req.AgentPurgeIntervalMins
	dscPullRaw["enable_configuration_version_cleanup"] = req.EnableConfigurationVersionCleanup
	dscPullRaw["configuration_version_max_keep"] = req.ConfigurationVersionMaxKeep
	dscPullRaw["configuration_version_cleanup_interval_mins"] = req.ConfigurationVersionCleanupIntervalMins
	dscPullRaw["enable_ephemeral_node_cleanup"] = req.EnableEphemeralNodeCleanup
	dscPullRaw["ephemeral_node_inactive_days"] = req.EphemeralNodeInactiveDays
	dscPullRaw["ephemeral_node_cleanup_interval_mins"] = req.EphemeralNodeCleanupIntervalMins
	dscPullRaw["enable_index_maintenance"] = req.EnableIndexMaintenance
	dscPullRaw["index_maintenance_interval_mins"] = req.IndexMaintenanceIntervalMins
	dscPullRaw["index_maintenance_vacuum"] = req.IndexMaintenanceVacuum
	fullConfig["dsc_pullserver"] = dscPullRaw

	data, err := json.MarshalIndent(fullConfig, "", "  ")
	if err != nil {
		f.w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(f.w).Encode(map[string]string{"error": "Failed to marshal config"})
		return false
	}
	// 0600: the config file contains secrets (shared_secret, database
	// password). We restrict reading to the owner.
	if err := os.WriteFile(configPath, data, 0600); err != nil {
		f.w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(f.w).Encode(map[string]string{"error": "Failed to write config"})
		return false
	}
	return true
}

// saveRepoSettings persists the configuration repository settings. The
// repository password is never returned by GET (only a masked placeholder), so a
// PUT carrying an empty field or that placeholder must not wipe or replace the
// stored secret.
func (f *schedulerConfigFlow) saveRepoSettings(req *SchedulerConfigDTO) bool {
	database := f.db
	saveRepoPassword := req.ConfigurationRepoPassword
	if passwordPreservesExisting(saveRepoPassword) {
		if existing, gerr := store.GetConfigurationRepoSettings(database); gerr == nil {
			saveRepoPassword = existing.RepositoryPassword
		}
	}
	if err := store.SaveConfigurationRepoSettings(database, config.Current.Database.Driver, store.ConfigurationRepoSettings{
		Enabled:                   req.EnableConfigurationRepoSync,
		URL:                       req.ConfigurationRepoURL,
		Branch:                    req.ConfigurationRepoBranch,
		Directory:                 req.ConfigurationRepoDirectory,
		CompilerScript:            req.ConfigurationCompilerScript,
		PowerShellExecutable:      req.ConfigurationPowerShellExecutable,
		RepositoryUsername:        req.ConfigurationRepoUsername,
		RepositoryPassword:        saveRepoPassword,
		SyncIntervalMins:          req.ConfigurationRepoSyncIntervalMins,
		CompileOnNodeRegistration: req.CompileOnNodeRegistration,
		LegacyImported:            true,
	}); err != nil {
		http.Error(f.w, "Failed to save configuration repository settings", http.StatusInternalServerError)
		return false
	}
	return true
}

// hotReload refreshes the in-memory config for immediate API visibility.
func (f *schedulerConfigFlow) hotReload(req *SchedulerConfigDTO) {
	config.Current.DSCPullServer.EnableReportAutoCleanup = req.EnableReportAutoCleanup
	config.Current.DSCPullServer.ReportRetentionDays = req.ReportRetentionDays
	config.Current.DSCPullServer.ReportCleanupIntervalMins = req.ReportCleanupIntervalMins
	config.Current.DSCPullServer.EnableReleaseCheck = req.EnableReleaseCheck
	config.Current.DSCPullServer.ReleaseCheckIntervalMins = req.ReleaseCheckIntervalMins
	config.Current.DSCPullServer.EnableLogRotation = req.EnableLogRotation
	config.Current.DSCPullServer.LogRotateMaxSizeMB = req.LogRotateMaxSizeMB
	config.Current.DSCPullServer.LogRotateMaxBackups = req.LogRotateMaxBackups
	config.Current.DSCPullServer.LogRotateMaxAgeDays = req.LogRotateMaxAgeDays
	config.Current.DSCPullServer.EnableAgentPurge = req.EnableAgentPurge
	config.Current.DSCPullServer.AgentPurgeRetentionDays = req.AgentPurgeRetentionDays
	config.Current.DSCPullServer.AgentPurgeIntervalMins = req.AgentPurgeIntervalMins
	config.Current.DSCPullServer.EnableConfigurationVersionCleanup = req.EnableConfigurationVersionCleanup
	config.Current.DSCPullServer.ConfigurationVersionMaxKeep = req.ConfigurationVersionMaxKeep
	config.Current.DSCPullServer.ConfigurationVersionCleanupIntervalMins = req.ConfigurationVersionCleanupIntervalMins
	config.Current.DSCPullServer.EnableEphemeralNodeCleanup = req.EnableEphemeralNodeCleanup
	config.Current.DSCPullServer.EphemeralNodeInactiveDays = req.EphemeralNodeInactiveDays
	config.Current.DSCPullServer.EphemeralNodeCleanupIntervalMins = req.EphemeralNodeCleanupIntervalMins
	config.Current.DSCPullServer.EnableIndexMaintenance = req.EnableIndexMaintenance
	config.Current.DSCPullServer.IndexMaintenanceIntervalMins = req.IndexMaintenanceIntervalMins
	config.Current.DSCPullServer.IndexMaintenanceVacuum = req.IndexMaintenanceVacuum
}

// auditUpdate records the scheduler config update.
func (f *schedulerConfigFlow) auditUpdate(req *SchedulerConfigDTO) {
	auditDB := f.db
	driverName := config.Current.Database.Driver
	details := fmt.Sprintf(
		"Updated scheduler config: report_cleanup(enable=%t, retention_days=%d, interval_mins=%d), release_check(enable=%t, interval_mins=%d), log_rotation(enable=%t, max_size_mb=%d, max_backups=%d, max_age_days=%d), configuration_repo_sync(enable=%t, interval_mins=%d, username=%q), agent_purge(enable=%t, retention_days=%d, interval_mins=%d), configuration_version_cleanup(enable=%t, max_keep=%d, interval_mins=%d), ephemeral_node_cleanup(enable=%t, inactive_days=%d, interval_mins=%d), index_maintenance(enable=%t, interval_mins=%d, vacuum=%t)",
		req.EnableReportAutoCleanup,
		req.ReportRetentionDays,
		req.ReportCleanupIntervalMins,
		req.EnableReleaseCheck,
		req.ReleaseCheckIntervalMins,
		req.EnableLogRotation,
		req.LogRotateMaxSizeMB,
		req.LogRotateMaxBackups,
		req.LogRotateMaxAgeDays,
		req.EnableConfigurationRepoSync,
		req.ConfigurationRepoSyncIntervalMins,
		req.ConfigurationRepoUsername,
		req.EnableAgentPurge,
		req.AgentPurgeRetentionDays,
		req.AgentPurgeIntervalMins,
		req.EnableConfigurationVersionCleanup,
		req.ConfigurationVersionMaxKeep,
		req.ConfigurationVersionCleanupIntervalMins,
		req.EnableEphemeralNodeCleanup,
		req.EphemeralNodeInactiveDays,
		req.EphemeralNodeCleanupIntervalMins,
		req.EnableIndexMaintenance,
		req.IndexMaintenanceIntervalMins,
		req.IndexMaintenanceVacuum,
	)
	_ = store.InsertAudit(auditDB, driverName, schedulerActorEmail(f.r, f.db), "update", "scheduler_config", details, f.r.RemoteAddr)
}

// SchedulerConfigAPIHandler exposes the scheduler configuration (config.json's
// dsc_pullserver + the configuration repository settings) for read/write. GET
// returns the current configuration; PUT updates it. Admin only (filtered at the
// routing level).
func SchedulerConfigAPIHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		f := &schedulerConfigFlow{w: w, r: r, db: dbConn}
		switch r.Method {
		case http.MethodGet:
			f.handleGet()
		case http.MethodPut:
			f.handlePut()
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}
}

func SchedulerRunCleanupAPIHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}

		database := dbConn

		retentionDays := config.Current.DSCPullServer.ReportRetentionDays
		if retentionDays <= 0 {
			http.Error(w, "Invalid report retention configuration", http.StatusBadRequest)
			return
		}

		startedAt := time.Now().UTC()
		nextRun := schedulerNextRunFromConfig(database, schedulerTaskReportCleanup)
		_ = store.BeginSchedulerTaskRun(database, config.Current.Database.Driver, schedulerTaskReportCleanup, schedulerDisplayName(schedulerTaskReportCleanup), "manual", startedAt, nextRun)

		deleted, err := store.CleanupOldReports(database, config.Current.Database.Driver, retentionDays)
		if err != nil {
			_ = store.InsertAudit(database, config.Current.Database.Driver, schedulerActorEmail(r, database), "run", "scheduler_task", fmt.Sprintf("Manual run failed: %s, error=%s", schedulerTaskReportCleanup, err.Error()), r.RemoteAddr)
			_ = store.CompleteSchedulerTaskRun(database, config.Current.Database.Driver, schedulerTaskReportCleanup, "error", err.Error(), time.Now().UTC(), nextRun)
			http.Error(w, "Cleanup failed", http.StatusInternalServerError)
			return
		}

		logs.Infof("[REPORT CLEANUP] Manual cleanup triggered from admin")
		_ = store.InsertAudit(database, config.Current.Database.Driver, schedulerActorEmail(r, database), "run", "scheduler_task", fmt.Sprintf("Manual run: %s, deleted=%d", schedulerTaskReportCleanup, deleted), r.RemoteAddr)
		_ = store.CompleteSchedulerTaskRun(database, config.Current.Database.Driver, schedulerTaskReportCleanup, "success", fmt.Sprintf("Deleted %d old report(s)", deleted), time.Now().UTC(), nextRun)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]int64{"deleted": deleted})
	}
}

// SchedulerRunAgentPurgeAPIHandler manually triggers purging of agents
// present in the trash for longer than the configured retention.
func SchedulerRunAgentPurgeAPIHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}

		retentionDays := config.Current.DSCPullServer.AgentPurgeRetentionDays
		if retentionDays <= 0 {
			http.Error(w, "Invalid agent purge retention configuration", http.StatusBadRequest)
			return
		}

		database := dbConn

		startedAt := time.Now().UTC()
		nextRun := schedulerNextRunFromConfig(database, schedulerTaskAgentPurge)
		_ = store.BeginSchedulerTaskRun(database, config.Current.Database.Driver, schedulerTaskAgentPurge, schedulerDisplayName(schedulerTaskAgentPurge), "manual", startedAt, nextRun)

		purged, err := store.PurgeDeletedAgents(database, config.Current.Database.Driver, retentionDays)
		if err != nil {
			_ = store.InsertAudit(database, config.Current.Database.Driver, schedulerActorEmail(r, database), "run", "scheduler_task", fmt.Sprintf("Manual run failed: %s, error=%s", schedulerTaskAgentPurge, err.Error()), r.RemoteAddr)
			_ = store.CompleteSchedulerTaskRun(database, config.Current.Database.Driver, schedulerTaskAgentPurge, "error", err.Error(), time.Now().UTC(), nextRun)
			http.Error(w, "Agent purge failed", http.StatusInternalServerError)
			return
		}

		logs.Infof("[AGENT PURGE] Manual purge triggered from admin, purged=%d", purged)
		_ = store.InsertAudit(database, config.Current.Database.Driver, schedulerActorEmail(r, database), "run", "scheduler_task", fmt.Sprintf("Manual run: %s, purged=%d", schedulerTaskAgentPurge, purged), r.RemoteAddr)
		_ = store.CompleteSchedulerTaskRun(database, config.Current.Database.Driver, schedulerTaskAgentPurge, "success", fmt.Sprintf("Purged %d trashed agent(s)", purged), time.Now().UTC(), nextRun)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]int64{"purged": purged})
	}
}

// SchedulerRunEphemeralNodeCleanupAPIHandler manually triggers moving to
// trash the ephemeral nodes inactive for longer than the configured duration.
func SchedulerRunEphemeralNodeCleanupAPIHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}

		inactiveDays := config.Current.DSCPullServer.EphemeralNodeInactiveDays
		if inactiveDays <= 0 {
			http.Error(w, "Invalid ephemeral node inactivity configuration", http.StatusBadRequest)
			return
		}

		database := dbConn

		startedAt := time.Now().UTC()
		nextRun := schedulerNextRunFromConfig(database, schedulerTaskEphemeralNodeCleanup)
		_ = store.BeginSchedulerTaskRun(database, config.Current.Database.Driver, schedulerTaskEphemeralNodeCleanup, schedulerDisplayName(schedulerTaskEphemeralNodeCleanup), "manual", startedAt, nextRun)

		trashed, err := store.TrashInactiveEphemeralNodes(database, config.Current.Database.Driver, inactiveDays)
		if err != nil {
			_ = store.InsertAudit(database, config.Current.Database.Driver, schedulerActorEmail(r, database), "run", "scheduler_task", fmt.Sprintf("Manual run failed: %s, error=%s", schedulerTaskEphemeralNodeCleanup, err.Error()), r.RemoteAddr)
			_ = store.CompleteSchedulerTaskRun(database, config.Current.Database.Driver, schedulerTaskEphemeralNodeCleanup, "error", err.Error(), time.Now().UTC(), nextRun)
			http.Error(w, "Ephemeral node cleanup failed", http.StatusInternalServerError)
			return
		}

		logs.Infof("[EPHEMERAL NODE CLEANUP] Manual cleanup triggered from admin, trashed=%d", trashed)
		_ = store.InsertAudit(database, config.Current.Database.Driver, schedulerActorEmail(r, database), "run", "scheduler_task", fmt.Sprintf("Manual run: %s, trashed=%d", schedulerTaskEphemeralNodeCleanup, trashed), r.RemoteAddr)
		_ = store.CompleteSchedulerTaskRun(database, config.Current.Database.Driver, schedulerTaskEphemeralNodeCleanup, "success", fmt.Sprintf("Trashed %d inactive ephemeral node(s)", trashed), time.Now().UTC(), nextRun)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]int64{"trashed": trashed})
	}
}

// SchedulerRunConfigurationVersionCleanupAPIHandler manually triggers the
// purge of configuration versions beyond the configured cap.
func SchedulerRunConfigurationVersionCleanupAPIHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}

		maxKeep := config.Current.DSCPullServer.ConfigurationVersionMaxKeep
		if maxKeep < 1 {
			http.Error(w, "Invalid configuration version retention configuration", http.StatusBadRequest)
			return
		}

		database := dbConn

		startedAt := time.Now().UTC()
		nextRun := schedulerNextRunFromConfig(database, schedulerTaskConfigurationVersionCleanup)
		_ = store.BeginSchedulerTaskRun(database, config.Current.Database.Driver, schedulerTaskConfigurationVersionCleanup, schedulerDisplayName(schedulerTaskConfigurationVersionCleanup), "manual", startedAt, nextRun)

		pruned, err := store.PruneOldConfigurationVersions(database, maxKeep)
		if err != nil {
			_ = store.InsertAudit(database, config.Current.Database.Driver, schedulerActorEmail(r, database), "run", "scheduler_task", fmt.Sprintf("Manual run failed: %s, error=%s", schedulerTaskConfigurationVersionCleanup, err.Error()), r.RemoteAddr)
			_ = store.CompleteSchedulerTaskRun(database, config.Current.Database.Driver, schedulerTaskConfigurationVersionCleanup, "error", err.Error(), time.Now().UTC(), nextRun)
			http.Error(w, "Configuration version cleanup failed", http.StatusInternalServerError)
			return
		}

		logs.Infof("[CONFIG VERSION CLEANUP] Manual cleanup triggered from admin, pruned=%d", pruned)
		_ = store.InsertAudit(database, config.Current.Database.Driver, schedulerActorEmail(r, database), "run", "scheduler_task", fmt.Sprintf("Manual run: %s, pruned=%d", schedulerTaskConfigurationVersionCleanup, pruned), r.RemoteAddr)
		_ = store.CompleteSchedulerTaskRun(database, config.Current.Database.Driver, schedulerTaskConfigurationVersionCleanup, "success", fmt.Sprintf("Pruned %d configuration version(s)", pruned), time.Now().UTC(), nextRun)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]int64{"pruned": pruned})
	}
}

// SchedulerRunIndexMaintenanceAPIHandler manually triggers index optimization.
// For SQLite, if index_maintenance_vacuum is enabled, a VACUUM is also
// executed (exclusive access: to be reserved for low-activity windows).
func SchedulerRunIndexMaintenanceAPIHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}

		database := dbConn
		driver := config.Current.Database.Driver
		vacuum := config.Current.DSCPullServer.IndexMaintenanceVacuum

		startedAt := time.Now().UTC()
		nextRun := schedulerNextRunFromConfig(database, schedulerTaskIndexMaintenance)
		_ = store.BeginSchedulerTaskRun(database, driver, schedulerTaskIndexMaintenance, schedulerDisplayName(schedulerTaskIndexMaintenance), "manual", startedAt, nextRun)

		message, err := store.RunIndexMaintenance(database, driver, vacuum)
		if err != nil {
			_ = store.InsertAudit(database, driver, schedulerActorEmail(r, database), "run", "scheduler_task", fmt.Sprintf("Manual run failed: %s, error=%s", schedulerTaskIndexMaintenance, err.Error()), r.RemoteAddr)
			_ = store.CompleteSchedulerTaskRun(database, driver, schedulerTaskIndexMaintenance, "error", err.Error(), time.Now().UTC(), nextRun)
			http.Error(w, "Index maintenance failed", http.StatusInternalServerError)
			return
		}

		logs.Infof("[INDEX MAINTENANCE] Manual run triggered from admin: %s", message)
		_ = store.InsertAudit(database, driver, schedulerActorEmail(r, database), "run", "scheduler_task", fmt.Sprintf("Manual run: %s, %s", schedulerTaskIndexMaintenance, message), r.RemoteAddr)
		_ = store.CompleteSchedulerTaskRun(database, driver, schedulerTaskIndexMaintenance, "success", message, time.Now().UTC(), nextRun)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"message": message})
	}
}

func SchedulerConfigFromApp(cfg *config.AppConfig) SchedulerConfigDTO {
	enableLogRotation := cfg.DSCPullServer.EnableLogRotation
	logRotateMaxSizeMB := cfg.DSCPullServer.LogRotateMaxSizeMB
	logRotateMaxBackups := cfg.DSCPullServer.LogRotateMaxBackups
	logRotateMaxAgeDays := cfg.DSCPullServer.LogRotateMaxAgeDays
	if !enableLogRotation && logRotateMaxSizeMB == 0 && logRotateMaxBackups == 0 && logRotateMaxAgeDays == 0 {
		enableLogRotation = true
		logRotateMaxSizeMB = 10
		logRotateMaxBackups = 5
		logRotateMaxAgeDays = 30
	}

	return SchedulerConfigDTO{
		EnableReportAutoCleanup:   cfg.DSCPullServer.EnableReportAutoCleanup,
		ReportRetentionDays:       cfg.DSCPullServer.ReportRetentionDays,
		ReportCleanupIntervalMins: cfg.DSCPullServer.ReportCleanupIntervalMins,
		EnableReleaseCheck:        cfg.DSCPullServer.EnableReleaseCheck,
		ReleaseCheckIntervalMins:  cfg.DSCPullServer.ReleaseCheckIntervalMins,
		EnableLogRotation:         enableLogRotation,
		LogRotateMaxSizeMB:        logRotateMaxSizeMB,
		LogRotateMaxBackups:       logRotateMaxBackups,
		LogRotateMaxAgeDays:       logRotateMaxAgeDays,
	}
}

func SchedulerRunReleaseCheckAPIHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}

		result, err := service.CheckLatestRelease(buildinfo.Version)
		driverName := "sqlite"
		if config.Current != nil && config.Current.Database.Driver != "" {
			driverName = config.Current.Database.Driver
		}
		startedAt := time.Now().UTC()
		nextRun := schedulerNextRunFromConfig(dbConn, schedulerTaskReleaseCheck)
		database := dbConn
		{
			_ = store.BeginSchedulerTaskRun(database, driverName, schedulerTaskReleaseCheck, schedulerDisplayName(schedulerTaskReleaseCheck), "manual", startedAt, nextRun)
		}
		if err != nil {
			http.Error(w, "Release check failed", http.StatusInternalServerError)
			logs.Warnf("[RELEASE CHECK] Manual release check failed: %s", err.Error())
			{
				_ = store.InsertAudit(database, driverName, schedulerActorEmail(r, database), "run", "scheduler_task", fmt.Sprintf("Manual run failed: %s, error=%s", schedulerTaskReleaseCheck, err.Error()), r.RemoteAddr)
				_ = store.CompleteSchedulerTaskRun(database, driverName, schedulerTaskReleaseCheck, "error", err.Error(), time.Now().UTC(), nextRun)
			}
			{
				_ = store.PersistReleaseCheckFailure(database, driverName)
			}
			return
		}
		{
			_ = store.PersistReleaseCheckSuccess(database, driverName, result.LatestRelease, result.LatestReleaseURL, result.UpdateAvailable)
			msg := "Already up to date"
			if result.UpdateAvailable {
				msg = fmt.Sprintf("Update available: %s", result.LatestRelease)
			}
			_ = store.CompleteSchedulerTaskRun(database, driverName, schedulerTaskReleaseCheck, "success", msg, time.Now().UTC(), nextRun)
		}

		if result.UpdateAvailable {
			logs.Infof("[RELEASE CHECK] Manual check: update available latest=%s, current=%s", result.LatestRelease, result.CurrentVersion)
		} else {
			logs.Infof("[RELEASE CHECK] Manual check: already up to date current=%s", result.CurrentVersion)
		}
		{
			_ = store.InsertAudit(database, driverName, schedulerActorEmail(r, database), "run", "scheduler_task", fmt.Sprintf("Manual run: %s, update_available=%t, latest=%s", schedulerTaskReleaseCheck, result.UpdateAvailable, result.LatestRelease), r.RemoteAddr)
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"current_version":    result.CurrentVersion,
			"latest_release":     result.LatestRelease,
			"latest_release_url": result.LatestReleaseURL,
			"update_available":   result.UpdateAvailable,
		})
	}
}

func SchedulerRunConfigurationRepoAPIHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		database := dbConn
		repoSettings, err := store.GetConfigurationRepoSettings(database)
		if err != nil {
			http.Error(w, "Failed to load configuration repository settings", http.StatusInternalServerError)
			return
		}
		if repoSettings.URL == "" || repoSettings.Directory == "" || repoSettings.CompilerScript == "" {
			http.Error(w, "Configuration repository is incomplete", http.StatusBadRequest)
			return
		}
		startedAt := time.Now().UTC()
		nextRun := schedulerNextRunFromConfig(database, schedulerTaskConfigurationRepoSync)
		driver := config.Current.Database.Driver
		_ = store.BeginSchedulerTaskRun(database, driver, schedulerTaskConfigurationRepoSync, schedulerDisplayName(schedulerTaskConfigurationRepoSync), "manual", startedAt, nextRun)
		config := service.ConfigurationRepoConfig{URL: repoSettings.URL, Branch: repoSettings.Branch, Directory: repoSettings.Directory, CompilerScript: repoSettings.CompilerScript, PowerShellExecutable: repoSettings.PowerShellExecutable, RepositoryUsername: repoSettings.RepositoryUsername, RepositoryPassword: repoSettings.RepositoryPassword, SecretCertificateFile: config.SecretCertFile(), SecretCertificateThumbprint: config.SecretCertThumbprint()}
		contexts, nodeAgentIDs, err := store.ListNodeCompilationContextsWithAgentIDs(database, driver)
		if err != nil {
			http.Error(w, "Failed to load node compilation contexts", http.StatusInternalServerError)
			return
		}
		config.NodeContexts = contexts
		config.ImportedCommit = store.ImportedCommitMarker{DB: database}
		changed, err := service.RunConfigurationRepoSync(config, func(compiled []service.CompiledConfiguration) (int, error) {
			return store.ImportCompiledConfigurationsAndAssign(database, compiled, nodeAgentIDs)
		})
		if err != nil {
			_ = store.InsertAudit(database, driver, schedulerActorEmail(r, database), "run", "scheduler_task", fmt.Sprintf("Manual run failed: %s, error=%s", schedulerTaskConfigurationRepoSync, err.Error()), r.RemoteAddr)
			_ = store.CompleteSchedulerTaskRun(database, driver, schedulerTaskConfigurationRepoSync, "error", err.Error(), time.Now().UTC(), nextRun)
			http.Error(w, "Configuration repository sync failed", http.StatusInternalServerError)
			return
		}
		// A global recompute recompiles all configurations from the current state:
		// nodes whose config was marked obsolete are now up to date.
		if changed > 0 {
			if _, err := database.Exec(`UPDATE agents SET needs_recompile = 0`); err != nil {
				logs.Errorf("[CONFIGURATION REPO] Error clearing needs_recompile: %v", err)
			}
		}
		message := fmt.Sprintf("Updated configurations: %d", changed)
		_ = store.InsertAudit(database, driver, schedulerActorEmail(r, database), "run", "scheduler_task", "Manual run: "+schedulerTaskConfigurationRepoSync+", "+message, r.RemoteAddr)
		_ = store.CompleteSchedulerTaskRun(database, driver, schedulerTaskConfigurationRepoSync, "success", message, time.Now().UTC(), nextRun)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]int{"updated": changed})
	}
}

func SchedulerRunLogCleanupAPIHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}

		startedAt := time.Now().UTC()
		nextRun := schedulerNextRunFromConfig(dbConn, schedulerTaskLogCleanup)
		driverName := config.Current.Database.Driver
		database := dbConn
		{
			_ = store.BeginSchedulerTaskRun(database, driverName, schedulerTaskLogCleanup, schedulerDisplayName(schedulerTaskLogCleanup), "manual", startedAt, nextRun)
		}

		deleted, err := logs.RunLogBackupCleanupNow()
		if err != nil {
			{
				_ = store.InsertAudit(database, driverName, schedulerActorEmail(r, database), "run", "scheduler_task", fmt.Sprintf("Manual run failed: %s, error=%s", schedulerTaskLogCleanup, err.Error()), r.RemoteAddr)
				_ = store.CompleteSchedulerTaskRun(database, driverName, schedulerTaskLogCleanup, "error", err.Error(), time.Now().UTC(), nextRun)
			}
			http.Error(w, "Log cleanup failed", http.StatusInternalServerError)
			return
		}

		logs.Infof("[LOG ROTATION] Manual backup cleanup triggered from admin")
		{
			_ = store.InsertAudit(database, driverName, schedulerActorEmail(r, database), "run", "scheduler_task", fmt.Sprintf("Manual run: %s, deleted=%d", schedulerTaskLogCleanup, deleted), r.RemoteAddr)
		}
		{
			_ = store.CompleteSchedulerTaskRun(database, driverName, schedulerTaskLogCleanup, "success", fmt.Sprintf("Deleted %d backup(s)", deleted), time.Now().UTC(), nextRun)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]int{"deleted": deleted})
	}
}

func SchedulerTasksAPIHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		database := dbConn

		driver := config.Current.Database.Driver
		for _, taskKey := range []string{
			schedulerTaskReportCleanup,
			schedulerTaskReleaseCheck,
			schedulerTaskLogCleanup,
			schedulerTaskAgentPurge,
			schedulerTaskConfigurationVersionCleanup,
			schedulerTaskEphemeralNodeCleanup,
			schedulerTaskIndexMaintenance,
			schedulerTaskDriftDetection,
		} {
			if err := store.UpsertSchedulerTask(database, driver, taskKey, schedulerDisplayName(taskKey), schedulerNextRunFromConfig(database, taskKey)); err != nil {
				logs.Warnf("[SCHEDULER] Failed to register scheduler task %q: %v", taskKey, err)
			}
		}

		tasks, err := store.ListSchedulerTasks(database)
		if err != nil {
			http.Error(w, "Failed to list tasks", http.StatusInternalServerError)
			return
		}
		for i := range tasks {
			tasks[i].Enabled = schedulerEnabledFromConfig(database, tasks[i].TaskName)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(tasks)
	}
}

func SchedulerTaskHistoryAPIHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		taskName := r.PathValue("task")
		if taskName == "" {
			http.Error(w, "Missing task", http.StatusBadRequest)
			return
		}
		database := dbConn

		limit := 20
		offset := 0
		if rawLimit := r.URL.Query().Get("limit"); rawLimit != "" {
			parsed, parseErr := strconv.Atoi(rawLimit)
			if parseErr != nil || parsed <= 0 {
				http.Error(w, "Invalid limit", http.StatusBadRequest)
				return
			}
			if parsed > 200 {
				parsed = 200
			}
			limit = parsed
		}
		if rawOffset := r.URL.Query().Get("offset"); rawOffset != "" {
			parsed, parseErr := strconv.Atoi(rawOffset)
			if parseErr != nil || parsed < 0 {
				http.Error(w, "Invalid offset", http.StatusBadRequest)
				return
			}
			offset = parsed
		}

		historyWithProbe, err := store.ListSchedulerTaskRunsPage(database, config.Current.Database.Driver, taskName, offset, limit+1)
		if err != nil {
			http.Error(w, "Failed to load history", http.StatusInternalServerError)
			return
		}
		hasMore := len(historyWithProbe) > limit
		history := historyWithProbe
		if hasMore {
			history = historyWithProbe[:limit]
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"items":    history,
			"limit":    limit,
			"offset":   offset,
			"has_more": hasMore,
		})
	}
}
