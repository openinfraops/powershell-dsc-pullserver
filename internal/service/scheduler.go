package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"runtime/debug"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
)

// ScheduledTask describes one recurring background task. Run performs a single
// execution and returns a human-readable outcome message (stored in the
// scheduler_tasks run history) and an error (nil on success). The scheduler
// records the begin/complete lifecycle and re-runs Run every Interval until the
// context is cancelled.
type ScheduledTask struct {
	Key         string
	DisplayName string
	Enabled     bool
	Interval    time.Duration
	Run         func(dbConn *sql.DB, driver string) (message string, err error)
}

// TaskRecorder persists scheduler task and run lifecycle events. The
// application supplies an implementation backed by the configured store so this
// package does not depend on the storage layer.
type TaskRecorder interface {
	// UpsertTask registers (or updates) a scheduler task and its next run time.
	UpsertTask(taskName, displayName string, nextRunAt *time.Time) error
	// BeginRun records the start of a run.
	BeginRun(taskName, displayName, triggerSource string, startedAt time.Time, nextRunAt *time.Time) error
	// CompleteRun records the outcome of a run and the next scheduled time.
	CompleteRun(taskName, status, message string, finishedAt time.Time, nextRunAt *time.Time) error
}

// firstRunTime returns the first scheduled run time for a task, or nil when the
// task is disabled (it is still registered so the Scheduler page shows it as
// inactive).
func firstRunTime(t ScheduledTask) *time.Time {
	if !t.Enabled {
		return nil
	}
	n := time.Now().UTC().Add(t.Interval)
	return &n
}

// StartScheduledTasks registers every task and launches a run loop for each
// enabled task. Tasks run immediately, then at their Interval until ctx is
// cancelled. Disabled tasks are registered but never run. The scheduler_tasks
// schema is unchanged.
func StartScheduledTasks(ctx context.Context, dbConn *sql.DB, driver string, recorder TaskRecorder, tasks []ScheduledTask) {
	for i := range tasks {
		t := &tasks[i]
		if err := recorder.UpsertTask(t.Key, t.DisplayName, firstRunTime(*t)); err != nil {
			logs.Warnf("[SCHEDULER] Failed to register scheduler task %q: %v", t.Key, err)
		}
		if !t.Enabled {
			continue
		}
		go runScheduledTaskLoop(ctx, dbConn, driver, recorder, *t)
	}
}

// runScheduledTaskLoop runs a single task immediately, then at every interval,
// recording each run's begin/complete. It stops when ctx is cancelled. Runs are
// sequential, so a long-running task simply delays the next tick rather than
// overlapping itself. A run also waits for the end of a manual one.
func runScheduledTaskLoop(ctx context.Context, dbConn *sql.DB, driver string, recorder TaskRecorder, t ScheduledTask) {
	if t.Interval <= 0 {
		runScheduledTask(dbConn, driver, recorder, t)
		return
	}
	// The interval counts from the start of the runs, as the recorded date of the next
	// one does, so the clock starts before the first run and not after it.
	ticker := time.NewTicker(t.Interval)
	defer ticker.Stop()
	run := func() {
		if stopped := runScheduledTask(dbConn, driver, recorder, t); stopped {
			// The ticks that came during the run are dropped: the task would start again
			// just after the administrator stopped it.
			ticker.Reset(t.Interval)
		}
	}
	run()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run()
		}
	}
}

// runScheduledTask does one automatic run and records it. It returns true when an
// administrator stopped it, or stopped the manual run that it waited for: it does not
// start then, and the next one comes after a full interval.
func runScheduledTask(dbConn *sql.DB, driver string, recorder TaskRecorder, t ScheduledTask) (stopped bool) {
	release, stopped := waitTaskSlot(t.Key)
	defer release()
	if stopped {
		next := time.Now().UTC().Add(t.Interval)
		if err := recorder.UpsertTask(t.Key, t.DisplayName, &next); err != nil {
			logs.Warnf("[SCHEDULER] Failed to record the next run of task %q: %v", t.Key, err)
		}
		return true
	}
	startedAt := time.Now().UTC()
	var nextRunAt *time.Time
	if t.Interval > 0 {
		n := startedAt.Add(t.Interval)
		nextRunAt = &n
	}
	if err := recorder.BeginRun(t.Key, t.DisplayName, "automatic", startedAt, nextRunAt); err != nil {
		logs.Warnf("[SCHEDULER] Failed to record the start of task %q: %v", t.Key, err)
	}

	message, runErr := runTask(t, dbConn, driver)
	stopped = errors.Is(runErr, ErrTaskStopped)
	finishedAt := time.Now().UTC()
	next := startedAt.Add(t.Interval)
	if stopped {
		next = finishedAt.Add(t.Interval)
	}
	status, message := TaskOutcome(message, runErr)
	if err := recorder.CompleteRun(t.Key, status, message, finishedAt, &next); err != nil {
		logs.Warnf("[SCHEDULER] Failed to record the completion of task %q: %v", t.Key, err)
	}
	return stopped
}

// runTask runs a task once. A panic is an error of the task: it must not stop the
// server and the nodes that depend on it.
func runTask(t ScheduledTask, dbConn *sql.DB, driver string) (message string, err error) {
	defer func() {
		if p := recover(); p != nil {
			logs.Errorf("[SCHEDULER] Task %q panicked: %v\n%s", t.Key, p, debug.Stack())
			message, err = "", fmt.Errorf("internal error: %v", p)
		}
	}()
	return t.Run(dbConn, driver)
}
