package service

import (
	"os/exec"
	"sync"

	"golang.org/x/sys/windows"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
)

// processJob is a job object: it holds a command and the processes that it starts.
type processJob struct {
	mu     sync.Mutex
	handle windows.Handle // 0 when the command is not in a job
	killed bool
}

// startProcessTree starts a command made with exec.CommandContext in a job object. When
// the context ends, the command is killed with the processes that it started. release is
// called once the command has ended; it does not kill what is still running.
func startProcessTree(cmd *exec.Cmd) (release func(), err error) {
	job := &processJob{}
	cmd.Cancel = func() error {
		job.mu.Lock()
		defer job.mu.Unlock()
		job.killed = true
		if job.handle != 0 {
			return windows.TerminateJobObject(job.handle, 1)
		}
		return cmd.Process.Kill()
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	if err := job.add(uint32(cmd.Process.Pid)); err != nil { // #nosec G115 -- a process id fits in 32 bits on Windows
		logs.Warnf("[CONFIGURATION REPO] The processes started by the compiler cannot be followed; a stop will only end the compiler: %v", err)
	}
	return job.close, nil
}

func (j *processJob) add(pid uint32) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.killed {
		return nil
	}
	process, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(process) }()
	handle, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return err
	}
	if err := windows.AssignProcessToJobObject(handle, process); err != nil {
		_ = windows.CloseHandle(handle)
		return err
	}
	j.handle = handle
	return nil
}

func (j *processJob) close() {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.handle != 0 {
		_ = windows.CloseHandle(j.handle)
		j.handle = 0
	}
}
