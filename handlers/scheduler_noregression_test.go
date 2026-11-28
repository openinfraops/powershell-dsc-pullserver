package handlers

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"go-dsc-pull/internal/db"
	"go-dsc-pull/internal/global"
	"go-dsc-pull/internal/schema"
)

// setupSchedulerTasksDB crée une base SQLite en mémoire avec la table
// scheduler_tasks utilisée par SchedulerTasksAPIHandler.
func setupSchedulerTasksDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", uniqueMemoryDSN(t))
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

// TestSchedulerTasksAPIHandler_EnabledMirrorsConfig vérifie que le endpoint
// de lecture des tâches expose un champ "enabled" calculé à partir de la
// configuration serveur, afin que la page Scheduler puisse afficher l'état
// activé/désactivé sans exposer la configuration (qui peut contenir des
// secrets) aux utilisateurs non-admin.
func TestSchedulerTasksAPIHandler_EnabledMirrorsConfig(t *testing.T) {
	database := setupSchedulerTasksDB(t)
	prevShared := db.Shared()
	db.SetShared(database)
	t.Cleanup(func() { db.SetShared(prevShared) })

	prevCfg := global.AppConfig
	global.AppConfig = &schema.AppConfig{
		Database: schema.DBConfig{Driver: "sqlite"},
		DSCPullServer: schema.HTTPConfig{
			EnableReportAutoCleanup:           true,
			EnableReleaseCheck:                false,
			EnableLogRotation:                 true,
			EnableAgentPurge:                  false,
			EnableConfigurationVersionCleanup: true,
			EnableEphemeralNodeCleanup:        true,
			EnableIndexMaintenance:            false,
		},
	}
	t.Cleanup(func() { global.AppConfig = prevCfg })

	req := httptest.NewRequest(http.MethodGet, "/api/v1/scheduler/tasks", nil)
	rec := httptest.NewRecorder()
	SchedulerTasksAPIHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	var tasks []db.SchedulerTaskInfo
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
