// Package cli implements the dsc-agent subcommands: run, enroll, install,
// uninstall, status, diagnose, config, lcm, version. WP1 ships config, enroll
// and version; the rest arrive with later work packages.
package cli

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/dscpm"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/enrol"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/installer"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/lcm"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/pendingkey"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// pendingKeyName is the name of the DPAPI-protected pending registration key
// file, stored next to the config (inside the agent state directory).
const pendingKeyName = "pending-registration.key"

// App carries the dependencies the CLI needs, all injectable for tests.
type App struct {
	Stdout     io.Writer
	Stderr     io.Writer
	ConfigPath string
	Stdin      io.Reader

	// Enrolment returns a store bound to the current config directory.
	Enrolment func() *pendingkey.Store
	// EnrolAttempt performs one registration attempt. When nil, the App builds a
	// real enrolment flow from the config/certificate/LCM. It is injectable so
	// tests can drive the enrolment state machine deterministically.
	EnrolAttempt func(ctx context.Context, key []byte) (enrol.Result, error)
	// LCM returns the LCM manager. When nil, lcm.NewManager is used. It is
	// injectable so tests can simulate a neutralised or reverted LCM.
	LCM func() lcm.Manager
	// WindowsCert runs agent-certificate.ps1. When nil the real script runs. It is
	// injectable because only Windows has the store.
	WindowsCert func(ctx context.Context, args ...string) error
	// Env/SetEnv read/clear environment variables (used to clear DSC_AGENT_KEY).
	Env    func(string) string
	SetEnv func(string) error
	// ReadFile/RemoveFile are used for the one-shot --key-file.
	ReadFile   func(string) ([]byte, error)
	RemoveFile func(string) error
	// Executable returns the absolute path to the running dsc-agent binary.
	Executable func() (string, error)

	// Install creates or updates the service. When nil, installer.Install is used.
	Install func(installer.Options) error
	// StopService stops the service and waits; Uninstall removes it. When nil, the
	// functions of the installer package are used.
	StopService func() error
	Uninstall   func(opts installer.Options, purge bool) error

	// client is the one of the engine: it knows whether the server asked for another
	// certificate. expiryWarned is when the end of the certificate was last logged.
	client       *dscpm.Client
	expiryWarned time.Time

	// LogProblem records a non-fatal logging problem (e.g. a log directory that
	// cannot be written), so `dsc-agent status` can report it (brief §7.5). It is
	// set by the run loop when it falls back to the event log.
	LogProblem string

	// Echo, when set by a -verbose command, also receives the log lines and the
	// verbose stream of DSC.
	Echo io.Writer
}

// NewApp returns an App wired to the real environment.
func NewApp(configPath string) *App {
	return &App{
		Stdout:     os.Stdout,
		Stderr:     os.Stderr,
		Stdin:      os.Stdin,
		ConfigPath: configPath,
		Env:        os.Getenv,
		SetEnv:     os.Unsetenv,
		ReadFile:   os.ReadFile,
		RemoveFile: os.Remove,
		Executable: os.Executable,
	}
}

// resolution returns a default pending-key store for the config path.
func (a *App) enrolmentStore() *pendingkey.Store {
	if a.Enrolment != nil {
		return a.Enrolment()
	}
	dir := filepath.Dir(a.ConfigPath)
	cfg := config.Default()
	return pendingkey.NewStore(filepath.Join(dir, pendingKeyName), pendingkey.NewMachineProtector(), time.Duration(cfg.EnrolmentTimeoutHours)*time.Hour)
}

// stateStore returns a state store bound to the config directory.
func (a *App) stateStore() *state.Store {
	return state.NewStore(statePath(a.ConfigPath))
}

// statePath is the state file path next to the config (the agent data dir).
func statePath(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), "state.json")
}

// lcmManager returns the configured LCM manager, or the platform default bound to
// the protected directory: every command that uses the LCM goes through here. It is
// injectable so tests can simulate a neutralised or reverted LCM.
func (a *App) lcmManager() lcm.Manager {
	if a.LCM != nil {
		return a.LCM()
	}
	return lcm.NewManager(a.protectedScriptDir())
}

// attemptEnrol performs one registration attempt with key. When EnrolAttempt is
// injected it is used unchanged; otherwise the App builds a real enrolment flow
// from the config, certificate and LCM (so the id is the LCM's, WP4/§5).
func (a *App) attemptEnrol(ctx context.Context, key []byte) (enrol.Result, error) {
	if a.EnrolAttempt != nil {
		return a.EnrolAttempt(ctx, key)
	}
	flow, err := a.newEnrolFlow()
	if err != nil {
		return enrol.Result{}, err
	}
	return flow.Register(ctx, key)
}
