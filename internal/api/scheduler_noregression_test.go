package api

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/testutil"

	_ "modernc.org/sqlite"

	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"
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
