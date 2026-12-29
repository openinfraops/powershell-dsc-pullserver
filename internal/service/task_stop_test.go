package service

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

const testWait = 10 * time.Second

func waitUntil(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(testWait); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timeout: %s", what)
}

// startSync launches a complete synchronisation as the Scheduler page does.
func (l *repoLab) startSync(key string, process func([]CompiledConfiguration) (int, error)) <-chan error {
	l.t.Helper()
	done := make(chan error, 1)
	task := ScheduledTask{Key: key, Run: func(*sql.DB, string) (string, error) {
		cfg := l.cfg
		cfg.StoppableAs(key)
		_, err := RunConfigurationRepoSync(cfg, process)
		return "", err
	}}
	if !StartTaskNow(task, nil, "sqlite", func() {}, func(_ string, err error) { done <- err }) {
		l.t.Fatal("the synchronisation did not start")
	}
	return done
}

func (l *repoLab) ended(done <-chan error) error {
	l.t.Helper()
	select {
	case err := <-done:
		// TaskRunning is false a moment before the slot can be taken again.
		waitUntil(l.t, "the slot is free", func() bool {
			slot := slotOf(l.t.Name())
			if !slot.mu.TryLock() {
				return false
			}
			slot.mu.Unlock()
			return true
		})
		return err
	case <-time.After(testWait):
		l.t.Fatal("the synchronisation did not end")
		return nil
	}
}

// expectStopped checks that nothing was published nor recorded, then that a new run
// publishes the same commit.
func (l *repoLab) expectStopped(err error) {
	l.t.Helper()
	if !errors.Is(err, ErrTaskStopped) {
		l.t.Fatalf("outcome = %v, want ErrTaskStopped", err)
	}
	l.expect("", "")
	if l.marker.commit != "" {
		l.t.Fatalf("the commit %s is recorded as imported", l.marker.commit)
	}
	if err := l.ended(l.startSync(l.t.Name(), l.publish)); err != nil {
		l.t.Fatalf("new run: %v", err)
	}
	l.expect("v1", "v1")
}

func TestStopSync_DuringGit(t *testing.T) {
	l := newRepoLab(t)
	reached := make(chan struct{}, 8)
	hold := func(r *http.Request) {
		reached <- struct{}{}
		select {
		case <-r.Context().Done():
		case <-time.After(testWait):
		}
	}
	l.onGit.Store(&hold)
	done := l.startSync(t.Name(), l.publish)
	<-reached
	if s := StopTask(t.Name()); s != StopPossible {
		t.Fatalf("stop = %v, want StopPossible", s)
	}
	err := l.ended(done)
	l.onGit.Store(nil)
	l.expectStopped(err)
}

func TestStopSync_DuringTheCompilation(t *testing.T) {
	l := newRepoLab(t)
	l.write(l.holdFlag, "", 0o644)
	done := l.startSync(t.Name(), l.publish)
	waitUntil(t, "the compiler starts", func() bool {
		pid, err := os.ReadFile(l.holdFlag + ".child")
		return err == nil && len(pid) > 0
	})
	StopTask(t.Name())
	err := l.ended(done)
	if removeErr := os.Remove(l.holdFlag); removeErr != nil {
		t.Fatal(removeErr)
	}
	l.expectStopped(err)
}

// A run that waits for the compilation of a single node can be stopped too.
func TestStopSync_WhileItWaits(t *testing.T) {
	l := newRepoLab(t)
	configurationRepoSlot <- struct{}{}
	done := l.startSync(t.Name(), l.publish)
	waitUntil(t, "the run can be stopped", func() bool { return TaskStopState(t.Name()) == StopPossible })
	StopTask(t.Name())
	err := l.ended(done)
	<-configurationRepoSlot
	l.expectStopped(err)
}

// The import is one transaction: a stop is refused, and the run ends as usual.
func TestStopSync_DuringTheImport(t *testing.T) {
	l := newRepoLab(t)
	importing, gate := make(chan struct{}), make(chan struct{})
	done := l.startSync(t.Name(), func(compiled []CompiledConfiguration) (int, error) {
		close(importing)
		<-gate
		return l.publish(compiled)
	})
	<-importing
	if s := StopTask(t.Name()); s != StopImpossible {
		t.Errorf("stop during the import = %v, want StopImpossible", s)
	}
	close(gate)
	if err := l.ended(done); err != nil {
		t.Fatal(err)
	}
	l.expect("v1", "v1")
	if l.marker.commit == "" {
		t.Fatal("the commit must be recorded")
	}
}

func TestStopTask_States(t *testing.T) {
	key := t.Name()
	if s := StopTask(key); s != StopImpossible {
		t.Fatalf("nothing runs: %v", s)
	}
	release, _ := waitTaskSlot(key)
	if s := StopTask(key); s != StopImpossible {
		t.Fatalf("a run that did not declare itself: %v", s)
	}
	ctx, finish := StoppableRun(key)
	if first, second := StopTask(key), StopTask(key); first != StopPossible || second != StopAsked {
		t.Fatalf("two stops = %v then %v", first, second)
	}
	if ctx.Err() == nil || !errors.Is(finish(), ErrTaskStopped) {
		t.Fatal("the stop came first: the import must not start")
	}
	release()
	if s := TaskStopState(key); s != StopImpossible {
		t.Fatalf("after the run: %v", s)
	}
}

// After a stop, the next automatic run waits for a full interval, even when a tick came
// during the run.
func TestStoppedAutomaticRunDoesNotStartAgainAtOnce(t *testing.T) {
	const interval = 400 * time.Millisecond
	var starts atomic.Int32
	task := ScheduledTask{Key: t.Name(), Enabled: true, Interval: interval, Run: func(*sql.DB, string) (string, error) {
		starts.Add(1)
		ctx, _ := StoppableRun(t.Name())
		<-ctx.Done()
		return "", context.Cause(ctx)
	}}
	rec := &fakeTaskRecorder{}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	StartScheduledTasks(ctx, nil, "sqlite", rec, []ScheduledTask{task})
	waitUntil(t, "first run", func() bool { return TaskStopState(task.Key) == StopPossible })
	time.Sleep(interval + interval/4) // a tick is waiting
	StopTask(task.Key)
	stoppedAt := time.Now()
	waitUntil(t, "the outcome", func() bool { _, ok := rec.completeFor(task.Key); return ok })
	c, _ := rec.completeFor(task.Key)
	if c.status != "cancelled" || c.next.Before(c.finished.Add(interval)) {
		t.Fatalf("outcome = %+v, want cancelled and a next run after a full interval", c)
	}
	waitUntil(t, "second run", func() bool { return starts.Load() == 2 })
	if waited := time.Since(stoppedAt); waited < interval*3/4 {
		t.Fatalf("the task started again %s after the stop", waited)
	}
	cancel()
	StopTask(task.Key)
}

// An automatic run that waited for a manual one does not start when that one is stopped.
func TestStopOfAManualRunCoversTheAutomaticOneThatWaits(t *testing.T) {
	release, _ := waitTaskSlot(t.Name())
	StoppableRun(t.Name())
	var ran atomic.Bool
	rec := &fakeTaskRecorder{}
	done := make(chan bool)
	go func() {
		done <- runScheduledTask(nil, "sqlite", rec, ScheduledTask{Key: t.Name(), Interval: time.Hour, Run: func(*sql.DB, string) (string, error) {
			ran.Store(true)
			return "", nil
		}})
	}()
	time.Sleep(50 * time.Millisecond) // let it wait
	StopTask(t.Name())
	release()
	if stopped := <-done; !stopped || ran.Load() || rec.upsertCount() != 1 {
		t.Fatalf("stopped=%v ran=%v upserts=%d", stopped, ran.Load(), rec.upsertCount())
	}
}

const treeRole, treeFile = "TEST_PROCESS_TREE_ROLE", "TEST_PROCESS_TREE_FILE"

// TestProcessTreeHelper is not a test: it is the compiler, then its child, of
// TestProcessTreeIsKilled.
func TestProcessTreeHelper(t *testing.T) {
	switch os.Getenv(treeRole) {
	case "compiler":
		child := exec.Command(os.Args[0], "-test.run=^TestProcessTreeHelper$")
		child.Env = append(os.Environ(), treeRole+"=child")
		child.Stdout, child.Stderr = os.Stdout, os.Stderr // it keeps the output open
		_ = child.Run()
	case "child":
		for end := time.Now().Add(time.Minute); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			f, err := os.OpenFile(os.Getenv(treeFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
			if err != nil {
				return
			}
			_, _ = f.WriteString(".")
			_ = f.Close()
		}
	}
}

// A stop also ends the processes started by the compiler. It runs on Windows too.
func TestProcessTreeIsKilled(t *testing.T) {
	alive := filepath.Join(t.TempDir(), "alive")
	size := func() int64 {
		info, err := os.Stat(alive)
		if err != nil {
			return 0
		}
		return info.Size()
	}
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestProcessTreeHelper$")
	cmd.Env = append(os.Environ(), treeRole+"=compiler", treeFile+"="+alive)
	done := make(chan error, 1)
	go func() { done <- runPowerShellCompilation(ctx, cmd) }()
	waitUntil(t, "the child runs", func() bool { return size() > 0 })
	cancel(ErrTaskStopped)
	select {
	case err := <-done:
		if !errors.Is(err, ErrTaskStopped) {
			t.Fatalf("outcome = %v", err)
		}
	case <-time.After(pipeCloseDelay / 2):
		t.Fatal("the child still holds the output of the compiler")
	}
	time.Sleep(200 * time.Millisecond)
	before := size()
	time.Sleep(300 * time.Millisecond)
	if after := size(); after != before {
		t.Fatal("the child is still running")
	}
}
