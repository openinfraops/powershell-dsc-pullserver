package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/certstore"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/installer"
)

// runInstall installs the DscAgent service. On a non-Windows build it reports
// that it is unsupported.
func (a *App) runInstall(args []string) int {
	exe, err := a.Executable()
	if err != nil {
		a.errorf("install: %v", err)
		return 1
	}
	// The agent never invents a server: without a valid configuration nothing is
	// changed on the node (F12).
	if _, err := config.Load(a.ConfigPath); err != nil {
		if os.IsNotExist(err) {
			a.errorf("install: %s is missing; write it first. Nothing was changed.", a.ConfigPath)
		} else {
			a.errorf("install: %s is not valid: %v. Nothing was changed.", a.ConfigPath, err)
		}
		return 1
	}
	if err := a.installService(a.installOptions(exe)); err != nil {
		a.errorf("install: %v", err)
		return 1
	}
	fmt.Fprintln(a.Stdout, "service installed")
	return 0
}

// runUninstall removes the DscAgent service, keeping data unless --purge. It
// restores the LCM to its previous settings before removing the service unless
// --keep-lcm-neutral is given (the brief: uninstall reverts the neutralisation),
// and removes the agent certificate only with --remove-cert.
func (a *App) runUninstall(args []string) int {
	purge := false
	keepNeutral := false
	removeCert := false
	for _, arg := range args {
		switch arg {
		case "--purge":
			purge = true
		case "--keep-lcm-neutral":
			keepNeutral = true
		case "--remove-cert":
			removeCert = true
		}
	}

	// Stop the service first: it must not run a cycle, or write its state, while the
	// LCM is being restored (F13).
	if err := a.stopService(); err != nil {
		a.errorf("uninstall: %v. Nothing was changed.", err)
		return 1
	}

	// Restore the LCM before removing the service, unless the operator asked to
	// keep it neutral. Failure to restore is a warning, not a hard stop: the
	// service must still be removable (WP4.8 / brief §7.7).
	if !keepNeutral {
		if err := a.restoreLCMForUninstall(); err != nil {
			a.errorf("uninstall: restore lcm: %v (continuing)", err)
		}
	}

	if removeCert {
		if err := a.removeCert(); err != nil {
			a.errorf("uninstall: remove cert: %v (continuing)", err)
		}
	}

	exe, err := a.Executable()
	if err != nil {
		a.errorf("uninstall: %v", err)
		return 1
	}
	if err := a.uninstallService(a.installOptions(exe), purge); err != nil {
		a.errorf("uninstall: %v", err)
		return 1
	}
	fmt.Fprintln(a.Stdout, "service uninstalled")
	return 0
}

// restoreLCMForUninstall reverses the neutralisation. Nothing recorded is not an
// error: the LCM was never neutralised by this agent.
func (a *App) restoreLCMForUninstall() error {
	ctx, cancel := context.WithTimeout(context.Background(), lcmTimeout)
	defer cancel()
	if err := a.restoreLCM(ctx); err != nil && !errors.Is(err, errNothingToRestore) {
		return err
	}
	return nil
}

// removeCert deletes the agent certificate identity (best-effort).
func (a *App) removeCert() error {
	dir := filepath.Join(filepath.Dir(a.ConfigPath), "certs")
	certs := certstore.NewStore(dir, hostname(), 2048, 365*24*time.Hour, 30)
	return certs.Remove()
}

// installOptions builds the installer options from the config path and exe.
func (a *App) installOptions(exe string) installer.Options {
	dataDir := filepath.Dir(a.ConfigPath)
	return installer.Options{
		ExePath:    exe,
		ConfigPath: a.ConfigPath,
		ProgramDir: installer.DefaultProgramDir,
		DataDir:    dataDir,
		WorkDir:    filepath.Join(dataDir, "work"),
		LogDir:     filepath.Join(dataDir, "logs"),
	}
}

// installService creates or updates the service. It is injectable for tests.
func (a *App) installService(opts installer.Options) error {
	if a.Install != nil {
		return a.Install(opts)
	}
	return installer.Install(opts)
}

func (a *App) stopService() error {
	if a.StopService != nil {
		return a.StopService()
	}
	return installer.StopService()
}

func (a *App) uninstallService(opts installer.Options, purge bool) error {
	if a.Uninstall != nil {
		return a.Uninstall(opts, purge)
	}
	return installer.Uninstall(opts, purge)
}
