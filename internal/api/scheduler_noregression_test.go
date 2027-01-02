package api

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"

	_ "modernc.org/sqlite"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// setupSchedulerTasksDB creates an in-memory SQLite DB with the scheduler_tasks
// table used by SchedulerTasksAPIHandler.
func setupSchedulerTasksDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", testutil.UniqueMemoryDSN(t))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { database.Close() })

	if _, err := database.Exec(`CREATE TABLE scheduler_tasks (
		task_name TEXT PRIMARY KEY,
		display_name TEXT NOT NULL,
		next_run_at TIMESTAMP NULL,
		last_run_at TIMESTAMP NULL,
		last_status TEXT NOT NULL DEFAULT 'idle',
		last_message TEXT NULL,
		updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`); err != nil {
		t.Fatalf("create scheduler_tasks: %v", err)
	}
	return database
}

// TestSchedulerTasksAPIHandler_EnabledMirrorsConfig verifies that the task
// listing endpoint exposes an "enabled" field computed from the server
// configuration, so the Scheduler page can display the enabled/disabled state
// without exposing the configuration (which may contain secrets) to non-admin
// users.
func TestSchedulerTasksAPIHandler_EnabledMirrorsConfig(t *testing.T) {
	database := setupSchedulerTasksDB(t)
	prevShared := store.Shared()
	store.SetShared(database)
	t.Cleanup(func() { store.SetShared(prevShared) })

	prevCfg := config.Current
	config.Current = &config.AppConfig{
		Database: config.DBConfig{Driver: "sqlite"},
		DSCPullServer: config.HTTPConfig{
			EnableReportAutoCleanup:           true,
			EnableReleaseCheck:                false,
			EnableLogRotation:                 true,
			EnableAgentPurge:                  false,
			EnableConfigurationVersionCleanup: true,
			EnableEphemeralNodeCleanup:        true,
			EnableIndexMaintenance:            false,
		},
	}
	t.Cleanup(func() { config.Current = prevCfg })

	// The server registers the tasks at start-up.
	for _, key := range []string{"report_cleanup", "release_check", "log_cleanup", "agent_purge", "configuration_version_cleanup", "ephemeral_node_cleanup", "index_maintenance"} {
		if err := store.UpsertSchedulerTask(database, "sqlite", key, key, nil); err != nil {
			t.Fatal(err)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/scheduler/tasks", nil)
	rec := httptest.NewRecorder()
	SchedulerTasksAPIHandler(database)(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	var tasks []store.SchedulerTaskInfo
	if err := json.NewDecoder(strings.NewReader(rec.Body.String())).Decode(&tasks); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	got := map[string]bool{}
	for _, task := range tasks {
		got[task.TaskName] = task.Enabled
	}

	want := map[string]bool{
		"report_cleanup":                true,
		"release_check":                 false,
		"log_cleanup":                   true,
		"agent_purge":                   false,
		"configuration_version_cleanup": true,
		"ephemeral_node_cleanup":        true,
		"index_maintenance":             false,
	}
	for taskName, expected := range want {
		value, ok := got[taskName]
		if !ok {
			t.Fatalf("response missing task %q", taskName)
		}
		if value != expected {
			t.Fatalf("task %q enabled = %v, want %v", taskName, value, expected)
		}
	}
}

// #50: the page reads the tasks every second. Reading must not write, or the date of
// the next run would never come closer.
func TestSchedulerTasksAPIHandler_DoesNotWrite(t *testing.T) {
	database := setupSchedulerTasksDB(t)
	prevCfg := config.Current
	config.Current = &config.AppConfig{
		Database:      config.DBConfig{Driver: "sqlite"},
		DSCPullServer: config.HTTPConfig{EnableReportAutoCleanup: true, ReportCleanupIntervalMins: 60},
	}
	t.Cleanup(func() { config.Current = prevCfg })
	next := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := store.UpsertSchedulerTask(database, "sqlite", "report_cleanup", "Report cleanup", &next); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`CREATE TRIGGER no_insert BEFORE INSERT ON scheduler_tasks BEGIN SELECT RAISE(FAIL, 'write'); END`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		SchedulerTasksAPIHandler(database)(rec, httptest.NewRequest(http.MethodGet, "/api/v1/scheduler/tasks", nil))
		var tasks []store.SchedulerTaskInfo
		if err := json.Unmarshal(rec.Body.Bytes(), &tasks); err != nil {
			t.Fatal(err)
		}
		if len(tasks) != 1 || tasks[0].NextRunAt == nil || !strings.HasPrefix(*tasks[0].NextRunAt, "2030-01-02") || !strings.Contains(*tasks[0].NextRunAt, "03:04:05") {
			t.Fatalf("read %d: %+v, want the recorded date", i+1, tasks)
		}
	}
}
