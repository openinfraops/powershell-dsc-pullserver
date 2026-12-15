package main

import (
	"database/sql"
	"fmt"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/buildinfo"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/service"
)

// Canonical keys of the scheduled tasks (identify scheduler_tasks rows).
const (
	taskReportCleanup               = "report_cleanup"
	taskReleaseCheck                = "release_check"
	taskLogCleanup                  = "log_cleanup"
	taskConfigurationRepoSync       = "configuration_repo_sync"
	taskAgentPurge                  = "agent_purge"
	taskConfigurationVersionCleanup = "configuration_version_cleanup"
	taskEphemeralNodeCleanup        = "ephemeral_node_cleanup"
	taskErrorDetection              = "error_detection"
	taskDriftDetection              = "drift_detection"
	taskDriftRetention              = "drift_retention"
	taskIndexMaintenance            = "index_maintenance"
	taskRolloutMonitor              = "rollout_monitor"
)

// logMaintenanceInterval is the log rotation interval (not configurable in
// config.json).
const logMaintenanceInterval = time.Hour

// intervalFromMins converts a configured interval in minutes into a duration,
// falling back to def when the value is <= 0.
func intervalFromMins(mins, def int) time.Duration {
	if mins <= 0 {
		mins = def
	}
	return time.Duration(mins) * time.Minute
}

// schedulerRecorder adapts the scheduler history functions (internal/db) to the
// service.TaskRecorder interface used by the task registry, without creating an
// import cycle between internal/service and internal/db.
type schedulerRecorder struct {
	dbConn *sql.DB
	driver string
}

func (r schedulerRecorder) UpsertTask(taskName, displayName string, nextRunAt *time.Time) error {
	return db.UpsertSchedulerTask(r.dbConn, r.driver, taskName, displayName, nextRunAt)
}

func (r schedulerRecorder) BeginRun(taskName, displayName, triggerSource string, startedAt time.Time, nextRunAt *time.Time) error {
	return db.BeginSchedulerTaskRun(r.dbConn, r.driver, taskName, displayName, triggerSource, startedAt, nextRunAt)
}

func (r schedulerRecorder) CompleteRun(taskName, status, message string, finishedAt time.Time, nextRunAt *time.Time) error {
	return db.CompleteSchedulerTaskRun(r.dbConn, r.driver, taskName, status, message, finishedAt, nextRunAt)
}

// buildScheduledTasks builds the list of scheduled tasks from the current
// configuration. Disabled (or misconfigured) tasks are included but marked
// disabled: they remain registered in scheduler_tasks (the Scheduler page shows
// them as inactive) but do not run.
func buildScheduledTasks(dbConn *sql.DB, repoSettings db.ConfigurationRepoSettings) []service.ScheduledTask {
	cfg := global.AppConfig.DSCPullServer
	return []service.ScheduledTask{
		reportCleanupTask(cfg),
		agentPurgeTask(cfg),
		configurationVersionCleanupTask(cfg),
		ephemeralNodeCleanupTask(cfg),
		errorDetectionTask(cfg),
		driftDetectionTask(dbConn, cfg),
		driftRetentionTask(cfg),
		rolloutMonitorTask(dbConn, cfg),
		releaseCheckTask(cfg),
		logCleanupTask(cfg),
		indexMaintenanceTask(cfg),
		configurationRepoSyncTask(repoSettings),
	}
}

// reportCleanupTask deletes reports older than the retention period and purges
// the corresponding error occurrences.
func reportCleanupTask(cfg schema.HTTPConfig) service.ScheduledTask {
	enabled := cfg.EnableReportAutoCleanup
	interval := intervalFromMins(cfg.ReportCleanupIntervalMins, 1440)
	retentionDays := cfg.ReportRetentionDays
	if enabled && retentionDays <= 0 {
		logs.WriteLogFile("WARN [REPORT CLEANUP] Disabled: report_retention_days must be > 0")
		enabled = false
	} else if enabled {
		logs.WriteLogFile(fmt.Sprintf("INFO [REPORT CLEANUP] Enabled: retention=%d day(s), interval=%d minute(s)", retentionDays, interval/time.Minute))
	}
	return service.ScheduledTask{
		Key:         taskReportCleanup,
		DisplayName: "Report cleanup",
		Enabled:     enabled,
		Interval:    interval,
		Run: func(dbConn *sql.DB, driver string) (string, error) {
			deleted, err := db.CleanupOldReports(dbConn, driver, retentionDays)
			if err != nil {
				logs.WriteLogFile(fmt.Sprintf("ERROR [REPORT CLEANUP] %v", err))
				return "", err
			}
			occPurged, occErr := db.PurgeErrorOccurrences(dbConn, driver, retentionDays)
			if occErr != nil {
				logs.WriteLogFile(fmt.Sprintf("WARN [REPORT CLEANUP] Error purging error occurrences: %v", occErr))
			}
			msg := fmt.Sprintf("Deleted %d old report(s), %d stale error occurrence(s)", deleted, occPurged)
			logs.WriteLogFile(fmt.Sprintf("INFO [REPORT CLEANUP] %s", msg))
			return msg, nil
		},
	}
}

// agentPurgeTask permanently deletes agents that have been in the trash longer
// than the retention period, along with their ephemeral error occurrences.
func agentPurgeTask(cfg schema.HTTPConfig) service.ScheduledTask {
	enabled := cfg.EnableAgentPurge
	interval := intervalFromMins(cfg.AgentPurgeIntervalMins, 1440)
	retentionDays := cfg.AgentPurgeRetentionDays
	if enabled && retentionDays <= 0 {
		logs.WriteLogFile("WARN [AGENT PURGE] Disabled: agent_purge_retention_days must be > 0")
		enabled = false
	} else if enabled {
		logs.WriteLogFile(fmt.Sprintf("INFO [AGENT PURGE] Enabled: retention=%d day(s), interval=%d minute(s)", retentionDays, interval/time.Minute))
	}
	return service.ScheduledTask{
		Key:         taskAgentPurge,
		DisplayName: "Agent trash purge",
		Enabled:     enabled,
		Interval:    interval,
		Run: func(dbConn *sql.DB, driver string) (string, error) {
			purged, err := db.PurgeDeletedAgents(dbConn, driver, retentionDays)
			if err != nil {
				logs.WriteLogFile(fmt.Sprintf("ERROR [AGENT PURGE] %v", err))
				return "", err
			}
			occPurged, occErr := db.PurgeEphemeralErrorOccurrences(dbConn)
			if occErr != nil {
				logs.WriteLogFile(fmt.Sprintf("WARN [AGENT PURGE] Error purging ephemeral error occurrences: %v", occErr))
			}
			msg := fmt.Sprintf("Purged %d trashed agent(s), %d ephemeral error occurrence(s)", purged, occPurged)
			logs.WriteLogFile(fmt.Sprintf("INFO [AGENT PURGE] %s", msg))
			return msg, nil
		},
	}
}

// configurationVersionCleanupTask removes historical configuration versions
// beyond the configured cap.
func configurationVersionCleanupTask(cfg schema.HTTPConfig) service.ScheduledTask {
	enabled := cfg.EnableConfigurationVersionCleanup
	interval := intervalFromMins(cfg.ConfigurationVersionCleanupIntervalMins, 1440)
	maxKeep := cfg.ConfigurationVersionMaxKeep
	if enabled && maxKeep < 1 {
		logs.WriteLogFile("WARN [CONFIG VERSION CLEANUP] Disabled: configuration_version_max_keep must be >= 1")
		enabled = false
	} else if enabled {
		logs.WriteLogFile(fmt.Sprintf("INFO [CONFIG VERSION CLEANUP] Enabled: max_keep=%d version(s), interval=%d minute(s)", maxKeep, interval/time.Minute))
	}
	return service.ScheduledTask{
		Key:         taskConfigurationVersionCleanup,
		DisplayName: "Configuration version retention",
		Enabled:     enabled,
		Interval:    interval,
		Run: func(dbConn *sql.DB, driver string) (string, error) {
			pruned, err := db.PruneOldConfigurationVersions(dbConn, maxKeep)
			if err != nil {
				logs.WriteLogFile(fmt.Sprintf("ERROR [CONFIG VERSION CLEANUP] %v", err))
				return "", err
			}
			msg := fmt.Sprintf("Pruned %d old configuration version(s)", pruned)
			logs.WriteLogFile(fmt.Sprintf("INFO [CONFIG VERSION CLEANUP] %s", msg))
			return msg, nil
		},
	}
}

// ephemeralNodeCleanupTask trashes (soft-deletes) ephemeral nodes
// (agents.persistent = 0) that have been inactive longer than the configured
// duration. The definitive purge remains the responsibility of the "agent purge"
// task.
func ephemeralNodeCleanupTask(cfg schema.HTTPConfig) service.ScheduledTask {
	enabled := cfg.EnableEphemeralNodeCleanup
	interval := intervalFromMins(cfg.EphemeralNodeCleanupIntervalMins, 1440)
	inactiveDays := cfg.EphemeralNodeInactiveDays
	if enabled && inactiveDays <= 0 {
		logs.WriteLogFile("WARN [EPHEMERAL NODE CLEANUP] Disabled: ephemeral_node_inactive_days must be > 0")
		enabled = false
	} else if enabled {
		logs.WriteLogFile(fmt.Sprintf("INFO [EPHEMERAL NODE CLEANUP] Enabled: inactive=%d day(s), interval=%d minute(s)", inactiveDays, interval/time.Minute))
	}
	return service.ScheduledTask{
		Key:         taskEphemeralNodeCleanup,
		DisplayName: "Ephemeral node cleanup",
		Enabled:     enabled,
		Interval:    interval,
		Run: func(dbConn *sql.DB, driver string) (string, error) {
			trashed, err := db.TrashInactiveEphemeralNodes(dbConn, driver, inactiveDays)
			if err != nil {
				logs.WriteLogFile(fmt.Sprintf("ERROR [EPHEMERAL NODE CLEANUP] %v", err))
				return "", err
			}
			msg := fmt.Sprintf("Trashed %d inactive ephemeral node(s)", trashed)
			logs.WriteLogFile(fmt.Sprintf("INFO [EPHEMERAL NODE CLEANUP] %s", msg))
			return msg, nil
		},
	}
}

// errorDetectionTask evaluates DSC error groups (spike / new error / error after
// deployment) and alerts on the detected groups.
func errorDetectionTask(cfg schema.HTTPConfig) service.ScheduledTask {
	enabled := cfg.EnableErrorDetection
	interval := intervalFromMins(cfg.ErrorDetectionIntervalMins, 5)
	detParams := db.ErrorDetectionParams{
		Now:              time.Now().UTC(),
		SpikeMinNodes:    5,
		SpikePercent:     10,
		NewWindow:        24 * time.Hour,
		DeploymentWindow: 60 * time.Minute,
		GracePeriod:      5 * time.Minute,
	}
	if cfg.ErrorSpikeMinNodes > 0 {
		detParams.SpikeMinNodes = cfg.ErrorSpikeMinNodes
	}
	if cfg.ErrorSpikePercent > 0 {
		detParams.SpikePercent = float64(cfg.ErrorSpikePercent)
	}
	if cfg.ErrorNewWindowHours > 0 {
		detParams.NewWindow = time.Duration(cfg.ErrorNewWindowHours) * time.Hour
	}
	if cfg.ErrorDeploymentWindowMins > 0 {
		detParams.DeploymentWindow = time.Duration(cfg.ErrorDeploymentWindowMins) * time.Minute
	}
	if cfg.ErrorDetectionRepeatMinutes > 0 {
		detParams.RepeatDelay = time.Duration(cfg.ErrorDetectionRepeatMinutes) * time.Minute
	}
	if cfg.ErrorDetectionGraceMinutes > 0 {
		detParams.GracePeriod = time.Duration(cfg.ErrorDetectionGraceMinutes) * time.Minute
	}
	if enabled {
		logs.WriteLogFile(fmt.Sprintf("INFO [ERROR DETECTION] Enabled: interval=%d minute(s), spike=%d node(s)/%d%%, new=%dh, deploy=%dm", interval/time.Minute, detParams.SpikeMinNodes, int(detParams.SpikePercent), cfg.ErrorNewWindowHours, cfg.ErrorDeploymentWindowMins))
	}
	return service.ScheduledTask{
		Key:         taskErrorDetection,
		DisplayName: "Error detection",
		Enabled:     enabled,
		Interval:    interval,
		Run: func(dbConn *sql.DB, driver string) (string, error) {
			results, err := db.RunErrorDetection(dbConn, detParams)
			if err != nil {
				logs.WriteLogFile(fmt.Sprintf("ERROR [ERROR DETECTION] %v", err))
				return "", err
			}
			alerted := 0
			for _, r := range results {
				if r.Alerted {
					alerted++
					logs.WriteLogFile("ALERT [ERROR DETECTION] " + r.Message)
				}
			}

			// Auto-archive resolved error groups that have not occurred for
			// more than the configured days (0 = disabled). A group that later
			// reappears is unarchived and set back to "reopened".
			archived := int64(0)
			if archiveDays := cfg.ErrorArchiveResolvedAfterDays; archiveDays > 0 {
				archived, err = db.ArchiveResolvedErrorGroups(dbConn, driver, archiveDays, time.Now())
				if err != nil {
					logs.WriteLogFile(fmt.Sprintf("ERROR [ERROR DETECTION] auto-archive: %v", err))
				} else if archived > 0 {
					logs.WriteLogFile(fmt.Sprintf("INFO [ERROR DETECTION] Archived %d resolved error group(s) idle > %d day(s)", archived, archiveDays))
				}
			}

			msg := fmt.Sprintf("Evaluated error groups: %d alert(s), %d archived", alerted, archived)
			logs.WriteLogFile(fmt.Sprintf("INFO [ERROR DETECTION] %s", msg))
			return msg, nil
		},
	}
}

// driftDetectionTask alerts on open configuration-drift events (resources whose
// state flips / regresses while the node's configuration checksum is unchanged),
// re-evaluating them on the configured interval and applying temporal
// deduplication (drift_alert_repeat_minutes).
func driftDetectionTask(dbConn *sql.DB, cfg schema.HTTPConfig) service.ScheduledTask {
	// The drift-detection knobs are resolved from the database (dsc_settings) as
	// the authoritative source, falling back to config.json then to the built-in
	// defaults when a knob is not configured (NULL). Centralizing them makes the
	// setting consistent across multiple application nodes.
	var dcfg db.DriftConfig
	if settings, err := db.GetDscSettings(dbConn); err == nil {
		dcfg = db.ResolveDriftConfig(settings, cfg)
	} else {
		dcfg = db.ResolveDriftConfig(db.DscSettings{}, cfg)
	}
	enabled := dcfg.Enabled
	interval := intervalFromMins(int(dcfg.Interval/time.Minute), 5)
	detParams := db.DriftDetectionParams{
		Now:       time.Now().UTC(),
		Repeat:    dcfg.Repeat,
		Period:    dcfg.Period,
		Threshold: dcfg.Threshold,
	}
	if enabled {
		logs.WriteLogFile(fmt.Sprintf("INFO [DRIFT DETECTION] Enabled: interval=%d minute(s), threshold=%d, period=%dh, repeat=%dm", interval/time.Minute, detParams.Threshold, int(detParams.Period/time.Hour), int(detParams.Repeat/time.Minute)))
	}
	return service.ScheduledTask{
		Key:         taskDriftDetection,
		DisplayName: "Drift detection",
		Enabled:     enabled,
		Interval:    interval,
		Run: func(dbConn *sql.DB, driver string) (string, error) {
			events, err := db.RunDriftDetection(dbConn, detParams)
			if err != nil {
				logs.WriteLogFile(fmt.Sprintf("ERROR [DRIFT DETECTION] %v", err))
				return "", err
			}
			alerted := len(events)
			for _, e := range events {
				logs.WriteLogFile(fmt.Sprintf("ALERT [DRIFT DETECTION] node=%s resource=%s type=%s transitions=%d", e.NodeName, e.ResourceID, e.DriftType, e.TransitionCount))
			}
			msg := fmt.Sprintf("Evaluated drift events: %d open (alert repeat window)", alerted)
			logs.WriteLogFile(fmt.Sprintf("INFO [DRIFT DETECTION] %s", msg))
			return msg, nil
		},
	}
}

// rolloutMonitorTask recomputes each deployment ring's gate state on an
// interval, drives promotion and raises a tray alert when a ring is blocked or
// auto-frozen. It only does work when the global "deploy by group" master
// switch (dsc_settings.group_deployment_enabled) is on; otherwise it registers
// as inactive.
func rolloutMonitorTask(dbConn *sql.DB, cfg schema.HTTPConfig) service.ScheduledTask {
	interval := intervalFromMins(cfg.RolloutMonitorIntervalMins, 1)
	enabled := false
	if settings, err := db.GetDscSettings(dbConn); err == nil {
		enabled = settings.GroupDeploymentEnabled
	} else {
		logs.WriteLogFile(fmt.Sprintf("WARN [ROLLOUT MONITOR] Cannot read settings to resolve enabled state: %v", err))
	}
	if enabled {
		logs.WriteLogFile(fmt.Sprintf("INFO [ROLLOUT MONITOR] Enabled: interval=%d minute(s)", interval/time.Minute))
	} else {
		logs.WriteLogFile("INFO [ROLLOUT MONITOR] Disabled (group_deployment_enabled off or unset)")
	}
	return service.ScheduledTask{
		Key:         taskRolloutMonitor,
		DisplayName: "Deployment rollout monitor",
		Enabled:     enabled,
		Interval:    interval,
		Run: func(dbConn *sql.DB, driver string) (string, error) {
			msg, err := db.RunRolloutMonitor(dbConn, driver)
			if err != nil {
				logs.WriteLogFile(fmt.Sprintf("ERROR [ROLLOUT MONITOR] %v", err))
				return "", err
			}
			logs.WriteLogFile(fmt.Sprintf("INFO [ROLLOUT MONITOR] %s", msg))
			return msg, nil
		},
	}
}

// driftRetentionTask deletes drift events that have been resolved for longer
// than the configured retention window, so historical (resolved) drift records
// do not accumulate indefinitely. Open events (active drift) are never deleted.
func driftRetentionTask(cfg schema.HTTPConfig) service.ScheduledTask {
	enabled := cfg.EnableDriftRetentionCleanup
	interval := intervalFromMins(cfg.DriftRetentionIntervalMins, 1440)
	retentionDays := cfg.DriftRetentionDays
	if enabled && retentionDays <= 0 {
		logs.WriteLogFile("WARN [DRIFT RETENTION] Disabled: drift_retention_days must be > 0")
		enabled = false
	} else if enabled {
		logs.WriteLogFile(fmt.Sprintf("INFO [DRIFT RETENTION] Enabled: retention=%d day(s), interval=%d minute(s)", retentionDays, interval/time.Minute))
	}
	return service.ScheduledTask{
		Key:         taskDriftRetention,
		DisplayName: "Drift event retention",
		Enabled:     enabled,
		Interval:    interval,
		Run: func(dbConn *sql.DB, driver string) (string, error) {
			deleted, err := db.PurgeOldDriftEvents(dbConn, driver, retentionDays)
			if err != nil {
				logs.WriteLogFile(fmt.Sprintf("ERROR [DRIFT RETENTION] %v", err))
				return "", err
			}
			msg := fmt.Sprintf("Deleted %d resolved drift event(s)", deleted)
			logs.WriteLogFile(fmt.Sprintf("INFO [DRIFT RETENTION] %s", msg))
			return msg, nil
		},
	}
}

// releaseCheckTask queries GitHub to detect a new version.
func releaseCheckTask(cfg schema.HTTPConfig) service.ScheduledTask {
	enabled := cfg.EnableReleaseCheck
	interval := intervalFromMins(cfg.ReleaseCheckIntervalMins, 1440)
	if enabled {
		logs.WriteLogFile(fmt.Sprintf("INFO [RELEASE CHECK] Enabled: interval=%d minute(s)", interval/time.Minute))
	}
	return service.ScheduledTask{
		Key:         taskReleaseCheck,
		DisplayName: "Release check",
		Enabled:     enabled,
		Interval:    interval,
		Run: func(dbConn *sql.DB, driver string) (string, error) {
			result, err := service.CheckLatestRelease(buildinfo.Version)
			if err != nil {
				logs.WriteLogFile(fmt.Sprintf("WARN [RELEASE CHECK] %v", err))
				if persistErr := db.PersistReleaseCheckFailure(dbConn, driver); persistErr != nil {
					logs.WriteLogFile(fmt.Sprintf("WARN [RELEASE CHECK] Failed to persist failure: %v", persistErr))
				}
				return "", err
			}
			if persistErr := db.PersistReleaseCheckSuccess(dbConn, driver, result.LatestRelease, result.LatestReleaseURL, result.UpdateAvailable); persistErr != nil {
				logs.WriteLogFile(fmt.Sprintf("WARN [RELEASE CHECK] Failed to persist result: %v", persistErr))
			}
			if result.UpdateAvailable {
				logs.WriteLogFile(fmt.Sprintf("INFO [RELEASE CHECK] Update available: current=%s latest=%s", result.CurrentVersion, result.LatestRelease))
				return fmt.Sprintf("Update available: %s", result.LatestRelease), nil
			}
			logs.WriteLogFile(fmt.Sprintf("INFO [RELEASE CHECK] Up to date: current=%s", result.CurrentVersion))
			return "Already up to date", nil
		},
	}
}

// indexMaintenanceTask optimizes indexes (and, for SQLite, optionally compacts
// the file via VACUUM). The behavior is adapted to the driver: SQLite uses
// PRAGMA optimize + REINDEX (optional VACUUM), MSSQL an online ALTER INDEX ...
// REORGANIZE. Opt-in: disabled by default.
func indexMaintenanceTask(cfg schema.HTTPConfig) service.ScheduledTask {
	enabled := cfg.EnableIndexMaintenance
	interval := intervalFromMins(cfg.IndexMaintenanceIntervalMins, 1440)
	vacuum := cfg.IndexMaintenanceVacuum
	if enabled {
		mode := "optimize+reindex"
		if vacuum {
			mode = "optimize+reindex+vacuum"
		}
		logs.WriteLogFile(fmt.Sprintf("INFO [INDEX MAINTENANCE] Enabled: interval=%d minute(s), mode=%s", interval/time.Minute, mode))
	} else {
		logs.WriteLogFile("INFO [INDEX MAINTENANCE] Disabled (opt-in, use index_maintenance_vacuum for SQLite VACUUM)")
	}
	return service.ScheduledTask{
		Key:         taskIndexMaintenance,
		DisplayName: "Index maintenance",
		Enabled:     enabled,
		Interval:    interval,
		Run: func(dbConn *sql.DB, driver string) (string, error) {
			message, err := db.RunIndexMaintenance(dbConn, driver, vacuum)
			if err != nil {
				logs.WriteLogFile(fmt.Sprintf("ERROR [INDEX MAINTENANCE] %v", err))
				return "", err
			}
			logs.WriteLogFile(fmt.Sprintf("INFO [INDEX MAINTENANCE] %s", message))
			return message, nil
		},
	}
}

// logCleanupTask removes excess/expired log backups.
func logCleanupTask(cfg schema.HTTPConfig) service.ScheduledTask {
	enabled := cfg.EnableLogRotation
	if enabled {
		logs.WriteLogFile(fmt.Sprintf("INFO [LOG ROTATION] Enabled: maintenance interval=%s", logMaintenanceInterval))
	}
	return service.ScheduledTask{
		Key:         taskLogCleanup,
		DisplayName: "Log rotate",
		Enabled:     enabled,
		Interval:    logMaintenanceInterval,
		Run: func(dbConn *sql.DB, driver string) (string, error) {
			deleted, err := logs.RunLogBackupCleanupNow()
			if err != nil {
				logs.WriteLogFile(fmt.Sprintf("ERROR [LOG ROTATION] %v", err))
				return "", err
			}
			msg := fmt.Sprintf("Deleted %d backup(s)", deleted)
			logs.WriteLogFile(fmt.Sprintf("INFO [LOG ROTATION] %s", msg))
			return msg, nil
		},
	}
}

// configurationRepoSyncTask synchronizes the Git repository and compiles then
// imports the MOF, without resolving node contexts as long as the repository has
// not changed.
func configurationRepoSyncTask(repoSettings db.ConfigurationRepoSettings) service.ScheduledTask {
	interval := intervalFromMins(repoSettings.SyncIntervalMins, 60)
	repoCfg := service.ConfigurationRepoConfig{
		URL:                         repoSettings.URL,
		Branch:                      repoSettings.Branch,
		Directory:                   repoSettings.Directory,
		CompilerScript:              repoSettings.CompilerScript,
		PowerShellExecutable:        repoSettings.PowerShellExecutable,
		RepositoryUsername:          repoSettings.RepositoryUsername,
		RepositoryPassword:          repoSettings.RepositoryPassword,
		SecretCertificateFile:       global.SecretCertFile(),
		SecretCertificateThumbprint: global.SecretCertThumbprint(),
	}
	if repoSettings.Enabled {
		logs.WriteLogFile(fmt.Sprintf("INFO [CONFIGURATION REPO] Enabled: interval=%d minute(s)", interval/time.Minute))
	} else {
		logs.WriteLogFile("INFO [CONFIGURATION REPO] Synchronization disabled")
	}
	return service.ScheduledTask{
		Key:         taskConfigurationRepoSync,
		DisplayName: "Configuration repository sync",
		Enabled:     repoSettings.Enabled,
		Interval:    interval,
		Run: func(dbConn *sql.DB, driver string) (string, error) {
			runConfig := repoCfg
			// Compilation context resolution is lazy: the repository is
			// synchronized first, and node properties are only resolved if the
			// repository has changed (actual compilation).
			runConfig.ResolveNodeContexts = func() ([]service.NodeCompilationContext, error) {
				contexts, _, contextErr := db.ListNodeCompilationContextsWithAgentIDs(dbConn)
				return contexts, contextErr
			}
			process := func(compiled []service.CompiledConfiguration) (int, error) {
				if len(compiled) == 0 {
					return 0, nil
				}
				_, nodeAgentIDs, contextErr := db.ListNodeCompilationContextsWithAgentIDs(dbConn)
				if contextErr != nil {
					return 0, contextErr
				}
				return db.ImportCompiledConfigurationsAndAssign(dbConn, compiled, nodeAgentIDs)
			}
			changed, err := service.RunConfigurationRepoSync(runConfig, process)
			if err != nil {
				logs.WriteLogFile(fmt.Sprintf("ERROR [CONFIGURATION REPO] %v", err))
				return "", err
			}
			return fmt.Sprintf("Updated configurations: %d", changed), nil
		},
	}
}
