//go:build !windows

package service

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

// startProcessTree starts a command made with exec.CommandContext in its own process
// group. When the context ends, the command is killed with the processes that it started.
// release is called once the command has ended.
func startProcessTree(cmd *exec.Cmd) (release func(), err error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	return func() {}, cmd.Start()
}
