package cli

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/logx"
)

// runLogs prints the last log lines for `dsc-agent logs`. It is read-only. The
// log file lives under the agent data directory, which is hardened to SYSTEM and
// Administrators, so only an elevated reader can see it (WP10, final).
func (a *App) runLogs(args []string) int {
	n := 10
	for i := 0; i < len(args); i++ {
		if args[i] == "--tail" {
			if i+1 >= len(args) {
				a.errorf("logs: --tail requires a number")
				return 2
			}
			var v int
			if _, err := fmt.Sscanf(args[i+1], "%d", &v); err != nil || v <= 0 {
				a.errorf("logs: --tail must be a positive integer")
				return 2
			}
			n = v
			i++
		}
	}
	logPath := filepath.Join(filepath.Dir(a.ConfigPath), "logs", "agent.log")
	lines, err := logx.Tail(logPath, n)
	if err != nil {
		a.errorf("logs: %v", err)
		return 1
	}
	if len(lines) == 0 {
		fmt.Fprintln(a.Stdout, "no log lines")
		return 0
	}
	fmt.Fprintln(a.Stdout, strings.Join(lines, "\n"))
	return 0
}
