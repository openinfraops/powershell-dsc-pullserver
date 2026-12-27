package store

import (
	"database/sql"
	"strings"
	"testing"
	"time"
)

func TestManualRunKeepsTheSchedule(t *testing.T) { checkManualRun(t, openMigratedSQLite(t), "sqlite") }

func TestMSSQL_ManualRunKeepsTheSchedule(t *testing.T) {
	host, port, user, pass := mssqlTestConfig(t)
	checkManualRun(t, mssqlFreshTestDB(t, user, pass, host, port), "mssql")
}

// checkManualRun: a manual run that overlaps an automatic one moves neither its date nor
// its line of the history.
func checkManualRun(t *testing.T, db *sql.DB, driver string) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	task := func() SchedulerTaskInfo {
		t.Helper()
		tasks, err := ListSchedulerTasks(db)
		must(err)
		for _, x := range tasks {
			if x.TaskName == "job" {
				return x
			}
		}
		t.Fatal("the task is not listed")
		return SchedulerTaskInfo{}
	}
	start := time.Date(2026, 12, 26, 18, 0, 0, 0, time.UTC)
	next := start.Add(time.Hour)
	must(BeginSchedulerTaskRun(db, driver, "job", "Job", "automatic", start, &next))
	must(BeginManualTaskRun(db, driver, "job", "Job", start.Add(time.Minute)))
	must(CompleteSchedulerTaskRun(db, driver, "job", "error", "automatic failed", start.Add(2*time.Minute), &next))
	must(CompleteManualTaskRun(db, driver, "job", "success", "manual ok", start.Add(3*time.Minute)))

	if got := task(); got.NextRunAt == nil || *got.NextRunAt != "2026-12-26 19:00:00" || got.LastStatus != "success" {
		t.Errorf("task = %+v, want the next run at 19:00", got)
	}
	runs, err := ListSchedulerTaskRunsPage(db, driver, "job", 0, 10)
	must(err)
	if len(runs) != 2 || runs[0].TriggerSource != "manual" || runs[0].Message != "manual ok" || runs[1].Message != "automatic failed" || runs[1].Status != "error" {
		t.Errorf("history = %+v", runs)
	}

	// An error longer than the column: the run ends all the same, with a short message.
	must(BeginManualTaskRun(db, driver, "job", "Job", start.Add(4*time.Minute)))
	must(CompleteManualTaskRun(db, driver, "job", "error", strings.Repeat("é", 508)+strings.Repeat("😀", 300), start.Add(5*time.Minute)))
	want := strings.Repeat("é", 508) + "..."
	if got := task(); got.LastStatus != "error" || got.LastMessage != want {
		t.Errorf("status = %q, message of %d characters", got.LastStatus, len([]rune(got.LastMessage)))
	}

	// A task that never ran: the manual run creates it, without a date.
	must(BeginManualTaskRun(db, driver, "new", "New", start))
	must(CompleteManualTaskRun(db, driver, "new", "success", "ok", start))
	var dates int
	must(db.QueryRow(`SELECT COUNT(*) FROM scheduler_tasks WHERE task_name = 'new' AND next_run_at IS NULL AND last_status = 'success'`).Scan(&dates))
	if dates != 1 {
		t.Error("the manual run of a new task is not recorded")
	}
}

// #8: the dates written by the application, now and before, must be readable by the
// purge.
func TestPurgeReadsTheDatesOfTheTrash(t *testing.T) {
	db := openMigratedSQLite(t)
	for _, id := range []string{"now", "old", "legacy", "legacy-recent"} {
		if _, err := db.Exec(`INSERT INTO agents (agent_id, node_name) VALUES (?, ?)`, id, id); err != nil {
			t.Fatal(err)
		}
		if err := SoftDeleteAgent(db, "sqlite", id, "admin"); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().UTC().AddDate(0, 0, -40)
	mustExecStore(t, db, `UPDATE agents SET deleted_at = ? WHERE agent_id = 'old'`, formatTS(past))
	mustExecStore(t, db, `UPDATE agents SET deleted_at = ? WHERE agent_id = 'legacy'`, past) // as before rc6
	mustExecStore(t, db, `UPDATE agents SET deleted_at = ? WHERE agent_id = 'legacy-recent'`, time.Now().UTC())
	n, err := PurgeDeletedAgents(db, "sqlite", 30)
	if err != nil || n != 2 {
		t.Fatalf("purged %d (%v), want 2", n, err)
	}
	if left := countOf(t, db, `SELECT COUNT(*) FROM agents WHERE agent_id IN ('now', 'legacy-recent')`); left != 2 {
		t.Fatal("a recent node was purged")
	}
}
