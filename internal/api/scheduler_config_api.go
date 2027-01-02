package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/buildinfo"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/service"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

const (
	schedulerTaskReportCleanup               = "report_cleanup"
	schedulerTaskReleaseCheck                = "release_check"
	schedulerTaskAPITokenCheck               = "api_token_check"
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
	case schedulerTaskAPITokenCheck:
		return "API token check"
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

// schedulerEnabledFromConfig reports whether a scheduled task is enabled under
// the current server configuration, so
// the Scheduler page can show the enabled state without exposing the scheduler
// configuration (which may contain secrets) to non-admin users.
func schedulerEnabledFromConfig(dbConn *sql.DB, taskName string) bool {
	switch taskName {
	case schedulerTaskReportCleanup:
		return config.Current.DSCPullServer.EnableReportAutoCleanup
	case schedulerTaskAPITokenCheck:
		return true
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
// config.json.
func (f *schedulerConfigFlow) writeConfigFile(req *SchedulerConfigDTO) bool {
	err := config.UpdateConfigFile(func(fullConfig map[string]interface{}) {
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
	})
	if err != nil {
		slog.Error("[CONFIG] The scheduler settings could not be written to the configuration file", "error", err)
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
	_ = store.InsertAudit(auditDB, driverName, schedulerActorEmail(f.r, f.db), "update", "scheduler_config", details, auth.ClientIP(f.r, config.Current.WebUI.TrustedProxies))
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

// startManualTask starts a task in the background for an administrator and answers at
// once: 202 when it starts, 409 when it is already running, automatic runs included.
// The outcome goes to the task list, its history and the audit log. run must not use
// the request, which is over by then.
func startManualTask(w http.ResponseWriter, r *http.Request, database *sql.DB, taskName string, run func(driver string) (string, error)) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	driver := "sqlite"
	var trustedProxies []string
	if config.Current != nil {
		trustedProxies = config.Current.WebUI.TrustedProxies
		if config.Current.Database.Driver != "" {
			driver = config.Current.Database.Driver
		}
	}
	actor, ip := schedulerActorEmail(r, database), auth.ClientIP(r, trustedProxies)

	task := service.ScheduledTask{Key: taskName, Run: func(_ *sql.DB, driver string) (string, error) { return run(driver) }}
	begin := func() {
		if err := store.BeginManualTaskRun(database, driver, taskName, schedulerDisplayName(taskName), time.Now().UTC()); err != nil {
			logs.Errorf("[SCHEDULER] Failed to record the start of task %q: %v", taskName, err)
		}
		logs.Infof("[SCHEDULER] Manual run of task %q started by %q", taskName, actor)
	}
	finish := func(message string, err error) {
		status, message := service.TaskOutcome(message, err)
		details := fmt.Sprintf("Manual run: %s, %s", taskName, message)
		switch status {
		case "error":
			details = fmt.Sprintf("Manual run failed: %s, error=%s", taskName, message)
			logs.Errorf("[SCHEDULER] Manual run of task %q failed: %v", taskName, err)
		case "cancelled":
			details = fmt.Sprintf("Manual run stopped: %s", taskName)
			logs.Infof("[SCHEDULER] Manual run of task %q stopped", taskName)
		default:
			logs.Infof("[SCHEDULER] Manual run of task %q finished: %s", taskName, message)
		}
		if err := store.InsertAudit(database, driver, actor, "run", "scheduler_task", details, ip); err != nil {
			logs.Errorf("[SCHEDULER] Failed to audit the manual run of task %q: %v", taskName, err)
		}
		if err := store.CompleteManualTaskRun(database, driver, taskName, status, message, time.Now().UTC()); err != nil {
			logs.Errorf("[SCHEDULER] Failed to record the completion of task %q: %v", taskName, err)
		}
	}
	if !service.StartTaskNow(task, database, driver, begin, finish) {
		http.Error(w, "This task is already running", http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "started", "task": taskName})
}

// SchedulerRunCleanupAPIHandler starts the deletion of the old reports.
func SchedulerRunCleanupAPIHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		retentionDays := config.Current.DSCPullServer.ReportRetentionDays
		if retentionDays <= 0 {
			http.Error(w, "Invalid report retention configuration", http.StatusBadRequest)
			return
		}
		startManualTask(w, r, dbConn, schedulerTaskReportCleanup, func(driver string) (string, error) {
			n, err := store.CleanupOldReports(dbConn, driver, retentionDays)
			return fmt.Sprintf("Deleted %d old report(s)", n), err
		})
	}
}

// SchedulerRunAgentPurgeAPIHandler starts the purge of the agents present in the trash
// for longer than the configured retention.
func SchedulerRunAgentPurgeAPIHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		retentionDays := config.Current.DSCPullServer.AgentPurgeRetentionDays
		if retentionDays <= 0 {
			http.Error(w, "Invalid agent purge retention configuration", http.StatusBadRequest)
			return
		}
		startManualTask(w, r, dbConn, schedulerTaskAgentPurge, func(driver string) (string, error) {
			n, err := store.PurgeDeletedAgents(dbConn, driver, retentionDays)
			return fmt.Sprintf("Purged %d trashed agent(s)", n), err
		})
	}
}

// SchedulerRunEphemeralNodeCleanupAPIHandler starts moving to the trash the ephemeral
// nodes inactive for longer than the configured duration.
func SchedulerRunEphemeralNodeCleanupAPIHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		inactiveDays := config.Current.DSCPullServer.EphemeralNodeInactiveDays
		if inactiveDays <= 0 {
			http.Error(w, "Invalid ephemeral node inactivity configuration", http.StatusBadRequest)
			return
		}
		startManualTask(w, r, dbConn, schedulerTaskEphemeralNodeCleanup, func(driver string) (string, error) {
			n, err := store.TrashInactiveEphemeralNodes(dbConn, driver, inactiveDays)
			return fmt.Sprintf("Trashed %d inactive ephemeral node(s)", n), err
		})
	}
}

// SchedulerRunConfigurationVersionCleanupAPIHandler starts the purge of configuration
// versions beyond the configured cap.
func SchedulerRunConfigurationVersionCleanupAPIHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		maxKeep := config.Current.DSCPullServer.ConfigurationVersionMaxKeep
		if maxKeep < 1 {
			http.Error(w, "Invalid configuration version retention configuration", http.StatusBadRequest)
			return
		}
		startManualTask(w, r, dbConn, schedulerTaskConfigurationVersionCleanup, func(string) (string, error) {
			n, err := store.PruneOldConfigurationVersions(dbConn, maxKeep)
			return fmt.Sprintf("Pruned %d configuration version(s)", n), err
		})
	}
}

// SchedulerRunIndexMaintenanceAPIHandler starts the index optimization. For SQLite, if
// index_maintenance_vacuum is enabled, a VACUUM is also executed (exclusive access: to
// be reserved for low-activity windows).
func SchedulerRunIndexMaintenanceAPIHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		vacuum := config.Current.DSCPullServer.IndexMaintenanceVacuum
		startManualTask(w, r, dbConn, schedulerTaskIndexMaintenance, func(driver string) (string, error) {
			return store.RunIndexMaintenance(dbConn, driver, vacuum)
		})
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

// SchedulerRunReleaseCheckAPIHandler starts the check of the latest release.
func SchedulerRunReleaseCheckAPIHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		startManualTask(w, r, dbConn, schedulerTaskReleaseCheck, func(driver string) (string, error) {
			result, err := service.CheckLatestRelease(buildinfo.Version)
			if err != nil {
				_ = store.PersistReleaseCheckFailure(dbConn, driver)
				return "", err
			}
			_ = store.PersistReleaseCheckSuccess(dbConn, driver, result.LatestRelease, result.LatestReleaseURL, result.UpdateAvailable)
			if result.UpdateAvailable {
				return fmt.Sprintf("Update available: %s", result.LatestRelease), nil
			}
			return "Already up to date", nil
		})
	}
}

// SchedulerRunConfigurationRepoAPIHandler starts the synchronization of the
// configuration repository and the compilation of the nodes.
func SchedulerRunConfigurationRepoAPIHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		repoSettings, err := store.GetConfigurationRepoSettings(dbConn)
		if err != nil {
			http.Error(w, "Failed to load configuration repository settings", http.StatusInternalServerError)
			return
		}
		if repoSettings.URL == "" || repoSettings.Directory == "" || repoSettings.CompilerScript == "" {
			http.Error(w, "Configuration repository is incomplete", http.StatusBadRequest)
			return
		}
		startManualTask(w, r, dbConn, schedulerTaskConfigurationRepoSync, func(driver string) (string, error) {
			contexts, nodeAgentIDs, err := store.ListNodeCompilationContextsWithAgentIDs(dbConn, driver)
			if err != nil {
				return "", err
			}
			repo := service.ConfigurationRepoConfig{
				URL:                         repoSettings.URL,
				Branch:                      repoSettings.Branch,
				Directory:                   repoSettings.Directory,
				CompilerScript:              repoSettings.CompilerScript,
				PowerShellExecutable:        repoSettings.PowerShellExecutable,
				RepositoryUsername:          repoSettings.RepositoryUsername,
				RepositoryPassword:          repoSettings.RepositoryPassword,
				SecretCertificateFile:       config.SecretCertFile(),
				SecretCertificateThumbprint: config.SecretCertThumbprint(),
				NodeContexts:                contexts,
				ImportedCommit:              store.ImportedCommitMarker{DB: dbConn},
			}
			repo.StoppableAs(schedulerTaskConfigurationRepoSync)
			changed, err := service.RunConfigurationRepoSync(repo, func(compiled []service.CompiledConfiguration) (int, error) {
				return store.ImportCompiledConfigurationsAndAssign(dbConn, compiled, nodeAgentIDs)
			})
			if err != nil {
				return "", err
			}
			// A global recompute recompiles all configurations from the current state:
			// nodes whose config was marked obsolete are now up to date.
			if changed > 0 {
				if _, err := dbConn.Exec(`UPDATE agents SET needs_recompile = 0`); err != nil {
					logs.Errorf("[CONFIGURATION REPO] Error clearing needs_recompile: %v", err)
				}
			}
			return fmt.Sprintf("Updated configurations: %d", changed), nil
		})
	}
}

// SchedulerStopConfigurationRepoAPIHandler stops the synchronization that is running,
// manual or automatic, unless it is already importing. It answers before the end of the
// run, which the task list then shows as cancelled.
func SchedulerStopConfigurationRepoAPIHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		const task = schedulerTaskConfigurationRepoSync
		switch service.StopTask(task) {
		case service.StopImpossible:
			message := "The synchronisation is not running"
			if service.TaskRunning(task) {
				message = "The synchronisation cannot be stopped now: it is starting, or it is importing the configurations"
			}
			http.Error(w, message, http.StatusConflict)
			return
		case service.StopPossible:
			actor := schedulerActorEmail(r, dbConn)
			logs.Infof("[SCHEDULER] Task %q stopped by %q", task, actor)
			if err := store.InsertAudit(dbConn, config.Current.Database.Driver, actor, "stop", "scheduler_task", "Stopped: "+task, auth.ClientIP(r, config.Current.WebUI.TrustedProxies)); err != nil {
				logs.Errorf("[SCHEDULER] Failed to audit the stop of task %q: %v", task, err)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "stopping", "task": task})
	}
}

// SchedulerRunLogCleanupAPIHandler starts the cleanup of the rotated logs.
func SchedulerRunLogCleanupAPIHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		startManualTask(w, r, dbConn, schedulerTaskLogCleanup, func(string) (string, error) {
			n, err := logs.RunLogBackupCleanupNow()
			return fmt.Sprintf("Deleted %d backup(s)", n), err
		})
	}
}

func SchedulerTasksAPIHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		database := dbConn

		// The page reads this every second: it must not write. The tasks are registered
		// at start-up, and each run records the date of the next one.
		// A task that ends during the read may be listed with its old status "running": it
		// counts as running until the next read, so its outcome is never missed.
		running := service.RunningTasks()
		tasks, err := store.ListSchedulerTasks(database)
		if err != nil {
			http.Error(w, "Failed to list tasks", http.StatusInternalServerError)
			return
		}
		for i := range tasks {
			tasks[i].Enabled = schedulerEnabledFromConfig(database, tasks[i].TaskName)
			tasks[i].Running = running[tasks[i].TaskName] || service.TaskRunning(tasks[i].TaskName)
			stop := service.TaskStopState(tasks[i].TaskName)
			tasks[i].CanStop, tasks[i].Stopping = stop == service.StopPossible, stop == service.StopAsked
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
