package service

import (
	"database/sql"
	"runtime/debug"
	"sync"
	"sync/atomic"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
)

// taskSlot lets a single run of a task go at a time, automatic or manual.
type taskSlot struct {
	mu      sync.Mutex
	running atomic.Bool
	stop    taskStop
}

var taskSlots sync.Map // task key to *taskSlot

func slotOf(key string) *taskSlot {
	slot, _ := taskSlots.LoadOrStore(key, &taskSlot{})
	return slot.(*taskSlot)
}

// taken marks the slot as used by a new run. The caller holds slot.mu.
func (s *taskSlot) taken() {
	s.stop.reset()
	s.running.Store(true)
}

func (s *taskSlot) release() {
	s.running.Store(false)
	s.stop.reset()
	s.mu.Unlock()
}

// waitTaskSlot waits for the end of the current run of the task, takes its place and
// returns the function that frees it. stopped is true when an administrator stopped the
// run that it waited for.
func waitTaskSlot(key string) (release func(), stopped bool) {
	slot := slotOf(key)
	before := slot.stop.count.Load()
	slot.mu.Lock()
	slot.taken()
	return slot.release, slot.stop.count.Load() != before
}

// TaskRunning reports whether a run of the task is in progress on this server. Unlike
// the status in the database, it cannot stay set after a run that ended.
func TaskRunning(key string) bool {
	return slotOf(key).running.Load()
}

// RunningTasks returns the tasks that TaskRunning reports.
func RunningTasks() map[string]bool {
	running := map[string]bool{}
	taskSlots.Range(func(key, slot any) bool {
		if slot.(*taskSlot).running.Load() {
			running[key.(string)] = true
		}
		return true
	})
	return running
}

// StartTaskNow runs a task once in the background and returns true, or returns false
// when the task is already running. begin is called before it returns, and finish with
// the outcome, before another run can start.
func StartTaskNow(t ScheduledTask, dbConn *sql.DB, driver string, begin func(), finish func(message string, err error)) bool {
	slot := slotOf(t.Key)
	if !slot.mu.TryLock() {
		return false
	}
	slot.taken()
	started := false
	defer func() {
		if !started { // begin panicked
			slot.release()
		}
	}()
	begin()
	started = true
	go func() {
		defer slot.release()
		// runTask handles a panic of the task. Outside a request, one in finish would
		// stop the server.
		defer func() {
			if p := recover(); p != nil {
				logs.Errorf("[SCHEDULER] Recording the outcome of task %q panicked: %v\n%s", t.Key, p, debug.Stack())
			}
		}()
		finish(runTask(t, dbConn, driver))
	}()
	return true
}
