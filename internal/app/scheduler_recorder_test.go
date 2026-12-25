package app

import (
	"database/sql"
	"testing"
	"time"
)

// TestSchedulerRecorderUpsertBeginComplete verifies that SchedulerRecorder (the
// TaskRecorder adapter) writes the expected rows on SQLite:
//   - UpsertTask inserts (and later updates) a scheduler_tasks row,
//   - BeginRun marks it running and adds a scheduler_task_runs row,
//   - CompleteRun closes the run and updates the task status.
func TestSchedulerRecorderUpsertBeginComplete(t *testing.T) {
	db := setupMigratedDB(t)
	rec := NewSchedulerRecorder(db, "sqlite")

	next := time.Now().UTC().Truncate(time.Second)
	started := next
	finished := next.Add(time.Minute)

	// UpsertTask: inserts a row with last_status 'idle'.
	if err := rec.UpsertTask("task-a", "Task A", &next); err != nil {
		t.Fatalf("UpsertTask: %v", err)
	}
	assertTask(t, db, "task-a", "Task A", "idle", "")

	// Upserting again updates the display name rather than inserting a second row.
	next2 := next.Add(5 * time.Minute)
	if err := rec.UpsertTask("task-a", "Task A (v2)", &next2); err != nil {
		t.Fatalf("UpsertTask update: %v", err)
	}
	assertTask(t, db, "task-a", "Task A (v2)", "idle", "")
	assertTaskCount(t, db, 1)

	// BeginRun: marks the task running and records a run row.
	if err := rec.BeginRun("task-a", "Task A (v2)", "schedule", started, &next); err != nil {
		t.Fatalf("BeginRun: %v", err)
	}
	assertTask(t, db, "task-a", "Task A (v2)", "running", "")
	var runsID int64
	if err := db.QueryRow(`SELECT id FROM scheduler_task_runs WHERE task_name='task-a'`).Scan(&runsID); err != nil {
		t.Fatalf("read run row: %v", err)
	}
	var runStatus, runTrigger string
	if err := db.QueryRow(`SELECT status, trigger_source FROM scheduler_task_runs WHERE id=?`, runsID).Scan(&runStatus, &runTrigger); err != nil {
		t.Fatalf("scan run row: %v", err)
	}
	if runStatus != "running" || runTrigger != "schedule" {
		t.Fatalf("run row status=%q trigger=%q, want running/schedule", runStatus, runTrigger)
	}

	// CompleteRun: closes the running run and updates the task status.
	if err := rec.CompleteRun("task-a", "success", "all good", finished, &next2); err != nil {
		t.Fatalf("CompleteRun: %v", err)
	}
	assertTask(t, db, "task-a", "Task A (v2)", "success", "all good")
	var doneSQL string
	if err := db.QueryRow(`SELECT status FROM scheduler_task_runs WHERE id=?`, runsID).Scan(&doneSQL); err != nil {
		t.Fatalf("rescan run row: %v", err)
	}
	if doneSQL != "success" {
		t.Fatalf("run row status after complete = %q, want success", doneSQL)
	}
	var finishedAt sql.NullString
	if err := db.QueryRow(`SELECT finished_at FROM scheduler_task_runs WHERE id=?`, runsID).Scan(&finishedAt); err != nil {
		t.Fatalf("read finished_at: %v", err)
	}
	if !finishedAt.Valid || finishedAt.String == "" {
		t.Fatalf("finished_at must be set after CompleteRun (got %q)", finishedAt.String)
	}
}

func assertTask(t *testing.T, db *sql.DB, name, display, status, message string) {
	t.Helper()
	var gotDisplay, gotStatus, gotMsg string
	err := db.QueryRow(`SELECT display_name, last_status, COALESCE(last_message,'') FROM scheduler_tasks WHERE task_name=?`, name).
		Scan(&gotDisplay, &gotStatus, &gotMsg)
	if err != nil {
		t.Fatalf("read scheduler_tasks %q: %v", name, err)
	}
	if gotDisplay != display || gotStatus != status || gotMsg != message {
		t.Fatalf("scheduler_tasks[%q] = {%q,%q,%q}, want {%q,%q,%q}", name, gotDisplay, gotStatus, gotMsg, display, status, message)
	}
}

func assertTaskCount(t *testing.T, db *sql.DB, want int) {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM scheduler_tasks`).Scan(&n); err != nil {
		t.Fatalf("count scheduler_tasks: %v", err)
	}
	if n != want {
		t.Fatalf("scheduler_tasks count = %d, want %d", n, want)
	}
}
