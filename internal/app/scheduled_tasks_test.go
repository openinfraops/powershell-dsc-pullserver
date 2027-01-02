package app

import (
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// TestIntervalFromMins verifies intervalFromMins fallback behaviour: a value
// <= 0 falls back to def, otherwise the configured minutes are used.
func TestIntervalFromMins(t *testing.T) {
	cases := []struct {
		name string
		mins int
		def  int
		want time.Duration
	}{
		{"zero falls back", 0, 5, 5 * time.Minute},
		{"negative falls back", -3, 5, 5 * time.Minute},
		{"positive used", 30, 5, 30 * time.Minute},
		{"large value used", 100000, 5, 100000 * time.Minute},
		{"one minute", 1, 5, time.Minute},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := intervalFromMins(c.mins, c.def); got != c.want {
				t.Fatalf("intervalFromMins(%d, %d) = %v, want %v", c.mins, c.def, got, c.want)
			}
		})
	}
}

// TestBuildScheduledTasks verifies that BuildScheduledTasks returns the 12
// canonical scheduled tasks in order, each carrying the right key, name and the
// interval/enabled state derived from the current configuration.
func TestBuildScheduledTasks(t *testing.T) {
	cfg := &config.AppConfig{
		Database: config.DBConfig{Driver: "sqlite"},
		DSCPullServer: config.HTTPConfig{
			EnableReportAutoCleanup:                 true,
			ReportRetentionDays:                     7,
			ReportCleanupIntervalMins:               30,
			EnableAgentPurge:                        true,
			AgentPurgeRetentionDays:                 30,
			AgentPurgeIntervalMins:                  60,
			EnableConfigurationVersionCleanup:       true,
			ConfigurationVersionMaxKeep:             10,
			ConfigurationVersionCleanupIntervalMins: 720,
			EnableEphemeralNodeCleanup:              true,
			EphemeralNodeInactiveDays:               15,
			EphemeralNodeCleanupIntervalMins:        120,
			EnableErrorDetection:                    true,
			ErrorDetectionIntervalMins:              10,
			EnableDriftDetection:                    true,
			DriftDetectionIntervalMins:              15,
			EnableDriftRetentionCleanup:             true,
			DriftRetentionDays:                      5,
			DriftRetentionIntervalMins:              240,
			EnableReleaseCheck:                      true,
			ReleaseCheckIntervalMins:                1440,
			EnableLogRotation:                       true,
			EnableIndexMaintenance:                  true,
			IndexMaintenanceIntervalMins:            1440,
			RolloutMonitorIntervalMins:              1,
		},
	}
	old := config.Current
	config.Current = cfg
	t.Cleanup(func() { config.Current = old })

	repo := store.ConfigurationRepoSettings{Enabled: true, SyncIntervalMins: 5, URL: "https://example.com/repo.git"}
	db := setupMigratedDB(t)
	tasks := BuildScheduledTasks(db, repo)

	wantKeys := []string{
		taskReportCleanup,
		taskAgentPurge,
		taskConfigurationVersionCleanup,
		taskEphemeralNodeCleanup,
		taskErrorDetection,
		taskDriftDetection,
		taskDriftRetention,
		taskRolloutMonitor,
		taskReleaseCheck,
		taskAPITokenCheck,
		taskLogCleanup,
		taskIndexMaintenance,
		taskConfigurationRepoSync,
	}
	if len(tasks) != len(wantKeys) {
		t.Fatalf("BuildScheduledTasks returned %d tasks, want %d", len(tasks), len(wantKeys))
	}

	got := map[string]struct {
		display  string
		interval time.Duration
		enabled  bool
	}{}
	for i, task := range tasks {
		if task.Key != wantKeys[i] {
			t.Fatalf("task[%d].Key = %q, want %q", i, task.Key, wantKeys[i])
		}
		if task.DisplayName == "" {
			t.Fatalf("task %q has an empty display name", task.Key)
		}
		got[task.Key] = struct {
			display  string
			interval time.Duration
			enabled  bool
		}{task.DisplayName, task.Interval, task.Enabled}
	}

	want := map[string]struct {
		interval time.Duration
		enabled  bool
	}{
		taskReportCleanup:               {30 * time.Minute, true},
		taskAgentPurge:                  {60 * time.Minute, true},
		taskConfigurationVersionCleanup: {720 * time.Minute, true},
		taskEphemeralNodeCleanup:        {120 * time.Minute, true},
		taskErrorDetection:              {10 * time.Minute, true},
		taskDriftDetection:              {15 * time.Minute, true},
		taskDriftRetention:              {240 * time.Minute, true},
		taskRolloutMonitor:              {time.Minute, true},
		taskReleaseCheck:                {1440 * time.Minute, true},
		taskAPITokenCheck:               {2 * time.Hour, true},
		taskLogCleanup:                  {logMaintenanceInterval, true},
		taskIndexMaintenance:            {1440 * time.Minute, true},
		taskConfigurationRepoSync:       {5 * time.Minute, true},
	}
	for key, w := range want {
		g, ok := got[key]
		if !ok {
			t.Fatalf("task %q was not returned", key)
		}
		if g.enabled != w.enabled {
			t.Errorf("task %q enabled = %v, want %v", key, g.enabled, w.enabled)
		}
		if g.interval != w.interval {
			t.Errorf("task %q interval = %v, want %v", key, g.interval, w.interval)
		}
	}

	// The config-repo task is disabled when the repository is disabled.
	cfg2 := &config.AppConfig{Database: config.DBConfig{Driver: "sqlite"}}
	config.Current = cfg2
	tasks2 := BuildScheduledTasks(db, store.ConfigurationRepoSettings{Enabled: false, SyncIntervalMins: 60})
	for _, task := range tasks2 {
		if task.Key == taskConfigurationRepoSync {
			if task.Enabled {
				t.Error("configuration repo sync must be disabled when the repo is disabled")
			}
			if task.Interval != 60*time.Minute {
				t.Errorf("configuration repo sync interval = %v, want 60*time.Minute (fallback)", task.Interval)
			}
		}
	}
}

// The tasks are built once, at start-up: each run must use the current time.
func TestDetectionTasksUseTheCurrentTime(t *testing.T) {
	old := config.Current
	config.Current = &config.AppConfig{
		Database:      config.DBConfig{Driver: "sqlite"},
		DSCPullServer: config.HTTPConfig{EnableErrorDetection: true, EnableDriftDetection: true},
	}
	t.Cleanup(func() { config.Current = old })
	db := setupMigratedDB(t)
	tasks := BuildScheduledTasks(db, store.ConfigurationRepoSettings{})
	for _, q := range []string{
		`INSERT INTO drift_events (agent_id, config_checksum, config_version, resource_id, resource_name, instance_name, module_name, drift_type, transition_count, status, first_seen, last_seen) VALUES ('a', 'c', '', 'r', '', '', '', 'flip', 5, 'open', '2026-01-01 00:00:00', '2026-01-01 00:00:00')`,
		`INSERT INTO error_groups (fingerprint, category, resource_type, first_config_version, status, first_seen, last_seen) VALUES ('f', 'c', 'r', '', 'open', datetime('now', '-1 hour'), datetime('now'))`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(1100 * time.Millisecond)
	start := time.Now().UTC().Format("2006-01-02 15:04:05")
	for key, query := range map[string]string{
		taskDriftDetection: `SELECT COALESCE(datetime(last_alerted_at), '') FROM drift_events`,
		taskErrorDetection: `SELECT COALESCE(datetime(last_alerted_at), '') FROM error_groups`,
	} {
		for _, task := range tasks {
			if task.Key != key {
				continue
			}
			if _, err := task.Run(db, "sqlite"); err != nil {
				t.Fatalf("%s: %v", key, err)
			}
		}
		var alerted string
		if err := db.QueryRow(query).Scan(&alerted); err != nil || alerted < start {
			t.Errorf("%s: alert dated %q, want %q or later (%v)", key, alerted, start, err)
		}
	}
}
