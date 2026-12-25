// Command dsc-agent is a Windows service that replaces the LCM's pull
// behaviour on a node while reusing the LCM's execution engine.
//
// WP1 ships config, enroll and version. The remaining subcommands (run, install,
// uninstall, status, diagnose, lcm) arrive with later work packages.
package main

import (
	"os"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/cli"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/config"
)

func main() {
	args, configPath := parseGlobalArgs(os.Args[1:])
	app := cli.NewApp(configPath)
	os.Exit(app.Run(args))
}

// parseGlobalArgs strips the leading --config flag (either --config <path> or
// --config=<path>) and returns the remaining args plus the resolved config path.
func parseGlobalArgs(args []string) ([]string, string) {
	configPath := config.DefaultPath
	rest := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--config":
			if i+1 < len(args) {
				configPath = args[i+1]
				i++
			}
		case strings.HasPrefix(arg, "--config="):
			configPath = strings.TrimPrefix(arg, "--config=")
		default:
			rest = append(rest, arg)
		}
	}
	return rest, configPath
}
