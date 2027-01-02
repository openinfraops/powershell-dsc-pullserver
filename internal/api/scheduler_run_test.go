package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/service"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// listedTask reads a task as the Scheduler page does.
func listedTask(t *testing.T, db *sql.DB, name string) store.SchedulerTaskInfo {
	t.Helper()
	rec := httptest.NewRecorder()
	SchedulerTasksAPIHandler(db)(rec, httptest.NewRequest(http.MethodGet, "/api/v1/scheduler/tasks", nil))
	var tasks []store.SchedulerTaskInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &tasks); err != nil {
		t.Fatalf("%v: %s", err, rec.Body.String())
	}
	for _, task := range tasks {
		if task.TaskName == name {
			return task
		}
	}
	t.Fatalf("task %q is not listed", name)
	return store.SchedulerTaskInfo{}
}

func waitForTask(t *testing.T, db *sql.DB, name string) store.SchedulerTaskInfo {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if task := listedTask(t, db, name); !task.Running {
			return task
		}
	}
	t.Fatalf("task %q never ended", name)
	return store.SchedulerTaskInfo{}
}

// "Run" answers before the end of the task, refuses a second launch, and the outcome
// goes to the list and the audit log.
func TestManualRunIsInTheBackground(t *testing.T) {
	// A file, like the server: in a shared memory database, a read makes the audit entry that
	// the task writes at the same time fail at once ("table is locked") instead of waiting.
	db, err := store.OpenDB(&config.DBConfig{Driver: "sqlite", Database: filepath.Join(t.TempDir(), "tasks.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := store.Migrate(db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	old := config.Current
	defer func() { config.Current = old }()
	config.Current = &config.AppConfig{Database: config.DBConfig{Driver: "sqlite"}}

	gate := make(chan struct{})
	launch := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		startManualTask(rec, httptest.NewRequest(http.MethodPost, "/run", nil), db, schedulerTaskConfigurationRepoSync, func(string) (string, error) {
			<-gate
			return "", errors.New("compiler produced no MOF files")
		})
		return rec
	}
	if rec := launch(); rec.Code != http.StatusAccepted || !strings.Contains(rec.Body.String(), `"status":"started"`) {
		t.Fatalf("first launch: %d %s", rec.Code, rec.Body.String())
	}
	if task := listedTask(t, db, schedulerTaskConfigurationRepoSync); !task.Running || task.LastStatus != "running" {
		t.Fatalf("during the run: %+v", task)
	}
	if rec := launch(); rec.Code != http.StatusConflict {
		t.Fatalf("second launch: %d, want 409", rec.Code)
	}
	close(gate)
	if task := waitForTask(t, db, schedulerTaskConfigurationRepoSync); task.LastStatus != "error" || task.LastMessage != "compiler produced no MOF files" {
		t.Fatalf("after the run: %+v", task)
	}
	var runs, audits int
	if err := db.QueryRow(`SELECT (SELECT COUNT(*) FROM scheduler_task_runs), (SELECT COUNT(*) FROM audit WHERE action = 'run' AND details LIKE 'Manual run failed: configuration_repo_sync%')`).Scan(&runs, &audits); err != nil {
		t.Fatal(err)
	}
	if runs != 1 || audits != 1 {
		t.Fatalf("%d run(s) and %d audit line(s), want one of each", runs, audits)
	}

	// A real route, from the launch to the result.
	config.Current.DSCPullServer.ReportRetentionDays = 30
	rec := httptest.NewRecorder()
	SchedulerRunCleanupAPIHandler(db)(rec, httptest.NewRequest(http.MethodPost, "/run", nil))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("cleanup: %d %s", rec.Code, rec.Body.String())
	}
	if task := waitForTask(t, db, schedulerTaskReportCleanup); task.LastStatus != "success" || task.LastMessage != "Deleted 0 old report(s)" {
		t.Fatalf("cleanup: %+v", task)
	}
}

// A task that ends while the list is read is never shown as ended with the status
// "running": the console would announce a success for a task that failed.
func TestTaskListNeverMissesTheOutcome(t *testing.T) {
	db, err := store.OpenDB(&config.DBConfig{Driver: "sqlite", Database: filepath.Join(t.TempDir(), "tasks.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := store.Migrate(db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	old := config.Current
	defer func() { config.Current = old }()
	config.Current = &config.AppConfig{Database: config.DBConfig{Driver: "sqlite"}}

	for i := 0; i < 200; i++ {
		rec := httptest.NewRecorder()
		startManualTask(rec, httptest.NewRequest(http.MethodPost, "/run", nil), db, schedulerTaskLogCleanup, func(string) (string, error) {
			return "", errors.New("failed")
		})
		if rec.Code != http.StatusAccepted {
			t.Fatalf("run %d: %d", i, rec.Code)
		}
		if task := waitForTask(t, db, schedulerTaskLogCleanup); task.LastStatus != "error" {
			t.Fatalf("run %d ended with the status %q", i, task.LastStatus)
		}
		for service.TaskRunning(schedulerTaskLogCleanup) {
			time.Sleep(time.Millisecond)
		}
	}
}

// "Stop" ends the synchronisation, says who asked in the audit log, and is refused when
// there is nothing to stop.
func TestStopSynchronisation(t *testing.T) {
	db := testutil.SetupMigratedDB(t)
	old := config.Current
	defer func() { config.Current = old }()
	config.Current = &config.AppConfig{Database: config.DBConfig{Driver: "sqlite"}}
	const task = schedulerTaskConfigurationRepoSync
	stop := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		SchedulerStopConfigurationRepoAPIHandler(db)(rec, httptest.NewRequest(http.MethodPost, "/stop", nil))
		return rec
	}
	if rec := stop(); rec.Code != http.StatusConflict {
		t.Fatalf("nothing runs: %d, want 409", rec.Code)
	}

	ready, gate := make(chan struct{}), make(chan struct{})
	startManualTask(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/run", nil), db, task, func(string) (string, error) {
		_, finish := service.StoppableRun(task)
		close(ready)
		<-gate
		return "", finish()
	})
	<-ready
	if got := listedTask(t, db, task); !got.CanStop || got.Stopping {
		t.Fatalf("before the stop: %+v", got)
	}
	for i := 0; i < 2; i++ { // the second click changes nothing
		if rec := stop(); rec.Code != http.StatusAccepted || !strings.Contains(rec.Body.String(), `"status":"stopping"`) {
			t.Fatalf("stop %d: %d %s", i, rec.Code, rec.Body.String())
		}
	}
	if got := listedTask(t, db, task); got.CanStop || !got.Stopping {
		t.Fatalf("after the stop: %+v", got)
	}
	close(gate)
	if got := waitForTask(t, db, task); got.LastStatus != "cancelled" || got.LastMessage != "Stopped by an administrator" {
		t.Fatalf("outcome: %+v", got)
	}
	if n := countRows(t, db, `SELECT COUNT(*) FROM audit WHERE action = 'stop' AND target = 'scheduler_task'`); n != 1 {
		t.Errorf("%d audit lines for the stop, want 1", n)
	}
	if n := countRows(t, db, `SELECT COUNT(*) FROM scheduler_task_runs WHERE status = 'cancelled'`); n != 1 {
		t.Errorf("%d cancelled runs in the history, want 1", n)
	}
}
