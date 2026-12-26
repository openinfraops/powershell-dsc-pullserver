package cli

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/engine"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/logx"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// verboseFlag accepts the PowerShell spelling and the usual ones.
func verboseFlag(args []string) (bool, error) {
	verbose := false
	for _, a := range args {
		switch strings.ToLower(a) {
		case "-verbose", "--verbose", "-v":
			verbose = true
		default:
			return false, fmt.Errorf("unknown argument %q", a)
		}
	}
	return verbose, nil
}

// runUpdateConfiguration asks the server now and applies what changed.
func (a *App) runUpdateConfiguration(args []string) int {
	return a.runManual("update-configuration", args, a.refresh)
}

// runStartConfiguration applies the configuration now, changed or not.
func (a *App) runStartConfiguration(args []string) int {
	return a.runManual("start-configuration", args, func(ctx context.Context, eng *engine.Engine, _ *logx.Logger) error {
		return eng.StartConfiguration(ctx)
	})
}

func (a *App) runManual(name string, args []string, action func(context.Context, *engine.Engine, *logx.Logger) error) int {
	verbose, err := verboseFlag(args)
	if err != nil {
		a.errorf("%s: %v", name, err)
		return 2
	}
	release, ok, err := a.stateStore().TryRunLock()
	if err != nil {
		a.errorf("%s: %v (run it as administrator)", name, err)
		return 1
	}
	if !ok {
		a.errorf("%s: a configuration run is already in progress, try again later", name)
		return 1
	}
	defer release()

	if verbose {
		a.Echo = a.Stdout
	}
	logger, closeLogger, err := a.newLogger()
	if err != nil {
		a.errorf("%s: cannot init logger: %v", name, err)
		return 1
	}
	defer closeLogger()
	if verbose {
		logger.SetLevel(logx.LevelDebug)
	}

	// Ctrl+C ends the run cleanly: the script is killed and the result recorded.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if status, err := a.checkLcm(ctx); status != state.LCMNeutral {
		if err != nil {
			a.errorf("%s: cannot read the LCM: %v", name, err)
			return 1
		}
		a.errorf("%s: the LCM is not neutral, %s", name, neutraliseHint)
		return 1
	}
	eng, err := a.newEngine(logger)
	if err != nil {
		a.errorf("%s: %v", name, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(ctx, eng.RunTimeout())
	defer cancel()
	runErr := action(ctx, eng, logger)

	if st, err := a.stateStore().Load(); err == nil {
		fmt.Fprintf(a.Stdout, "result: %s %s\n", st.LastRun.Result, st.LastRun.ErrorCode)
		for _, c := range st.ConfigNames {
			applied := st.Configs[c].Checksum
			if applied == "" {
				applied = "(not applied)"
			}
			fmt.Fprintf(a.Stdout, "config: %s -> %s\n", c, applied)
		}
	}
	if runErr != nil {
		a.errorf("%s: %v", name, runErr)
		return 1
	}
	return 0
}
