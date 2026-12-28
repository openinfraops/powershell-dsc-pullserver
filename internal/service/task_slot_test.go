package service

import (
	"context"
	"database/sql"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type nopRecorder struct{}

func (nopRecorder) UpsertTask(string, string, *time.Time) error { return nil }
func (nopRecorder) BeginRun(string, string, string, time.Time, *time.Time) error {
	return nil
}
func (nopRecorder) CompleteRun(string, string, string, time.Time, *time.Time) error { return nil }

// A task runs in the background, and a second launch is refused until it ends.
func TestStartTaskNowRefusesASecondRun(t *testing.T) {
	gate, done := make(chan struct{}), make(chan string, 2)
	task := ScheduledTask{Key: "slot-second-run", Run: func(*sql.DB, string) (string, error) { <-gate; return "ok", nil }}
	start := func() bool {
		return StartTaskNow(task, nil, "sqlite", func() {}, func(m string, _ error) { done <- m })
	}
	if !start() {
		t.Fatal("the first launch must start")
	}
	if !TaskRunning(task.Key) || start() {
		t.Fatal("a second launch must be refused while the task runs")
	}
	if !StartTaskNow(ScheduledTask{Key: "slot-other", Run: func(*sql.DB, string) (string, error) { return "", nil }}, nil, "sqlite", func() {}, func(string, error) {}) {
		t.Fatal("another task must not be blocked")
	}
	close(gate)
	if m := <-done; m != "ok" {
		t.Fatalf("message = %q", m)
	}
	release, _ := waitTaskSlot(task.Key)
	release()
	if TaskRunning(task.Key) || !start() {
		t.Fatal("the task must be free after its end")
	}
	<-done
}

// A panic is the error of the task: it neither stops the server nor keeps the slot.
func TestStartTaskNowSurvivesAPanic(t *testing.T) {
	done := make(chan error, 1)
	task := ScheduledTask{Key: "slot-panic", Run: func(*sql.DB, string) (string, error) { panic("boom") }}
	StartTaskNow(task, nil, "sqlite", func() {}, func(_ string, err error) { done <- err })
	if err := <-done; err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("err = %v", err)
	}
	release, _ := waitTaskSlot(task.Key)
	release()
	if TaskRunning(task.Key) {
		t.Fatal("the task must be free after a panic")
	}
}

// An automatic run waits for the end of a manual one.
func TestScheduledRunWaitsForAManualRun(t *testing.T) {
	gate, auto := make(chan struct{}), make(chan struct{})
	var manualEnded atomic.Bool
	manual := ScheduledTask{Key: "slot-auto", Run: func(*sql.DB, string) (string, error) { <-gate; return "", nil }}
	StartTaskNow(manual, nil, "sqlite", func() {}, func(string, error) { manualEnded.Store(true) })
	go runScheduledTaskLoop(context.Background(), nil, "sqlite", nopRecorder{}, ScheduledTask{Key: "slot-auto", Run: func(*sql.DB, string) (string, error) {
		if !manualEnded.Load() {
			t.Error("the automatic run started during the manual one")
		}
		close(auto)
		return "", nil
	}})
	time.Sleep(50 * time.Millisecond)
	close(gate)
	select {
	case <-auto:
	case <-time.After(5 * time.Second):
		t.Fatal("the automatic run never started")
	}
}

// The code around the task may fail too: the server goes on, and the task stays usable.
func TestStartTaskNowSurvivesAPanicAroundTheTask(t *testing.T) {
	run := func(*sql.DB, string) (string, error) { return "", nil }

	StartTaskNow(ScheduledTask{Key: "slot-finish", Run: run}, nil, "sqlite", func() {}, func(string, error) { panic("finish") })
	release, _ := waitTaskSlot("slot-finish")
	release()

	func() {
		defer func() { _ = recover() }()
		StartTaskNow(ScheduledTask{Key: "slot-begin", Run: run}, nil, "sqlite", func() { panic("begin") }, func(string, error) {})
	}()
	if TaskRunning("slot-begin") {
		t.Fatal("the slot is still taken after a failed start")
	}
}

// freeSlot waits for the end of the run of a task.
func freeSlot(key string) {
	release, _ := waitTaskSlot(key)
	release()
}
