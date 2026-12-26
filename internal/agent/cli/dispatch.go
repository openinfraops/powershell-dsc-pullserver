package cli

import (
	"fmt"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/version"
)

// Run dispatches a dsc-agent subcommand and returns the process exit code.
func (a *App) Run(args []string) int {
	if len(args) == 0 {
		a.usage()
		return 2
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "version":
		fmt.Fprintln(a.Stdout, version.Short())
		return 0
	case "config":
		return a.runConfig(rest)
	case "enroll":
		return a.runEnroll(rest)
	case "status":
		return a.runStatus(rest)
	case "diagnose":
		return a.runDiagnose(rest)
	case "lcm":
		return a.runLcm(rest)
	case "cert":
		return a.runCert(rest)
	case "logs":
		return a.runLogs(rest)
	case "install":
		return a.runInstall(rest)
	case "uninstall":
		return a.runUninstall(rest)
	case "update-configuration":
		return a.runUpdateConfiguration(rest)
	case "start-configuration":
		return a.runStartConfiguration(rest)
	case "run":
		return a.runServiceCommand(rest)
	default:
		a.usage()
		return 2
	}
}

func (a *App) usage() {
	fmt.Fprintln(a.Stderr, "Usage: dsc-agent <command> [args]")
	fmt.Fprintln(a.Stderr, "Commands:")
	for _, c := range []string{
		"version",
		"config show|set <key> <value>|validate [<path>]",
		"enroll [--key-file <path>] [--cancel]",
		"status",
		"diagnose",
		"cert install [--renew]",
		"lcm show|neutralise|restore",
		"logs --tail <n>",
		"update-configuration [-verbose]",
		"start-configuration [-verbose]",
		"install",
		"uninstall [--purge] [--keep-lcm-neutral] [--remove-cert]",
		"run",
	} {
		fmt.Fprintln(a.Stderr, "  "+c)
	}
}

// splitArgs returns the first non-empty token, trimmed.
func firstArg(args []string) string {
	if len(args) == 0 {
		return ""
	}
	return strings.TrimSpace(args[0])
}
