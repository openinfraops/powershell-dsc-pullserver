// Package installer installs and uninstalls the dsc-agent Windows service,
// laying down the protected directories and their ACLs. Install/uninstall is
// idempotent: re-running install updates an existing service, and uninstall
// keeps data unless --purge.
package installer

// Fixed service and event-log identities.
const (
	ServiceName = "DscAgent"
	DisplayName = "DSC Agent"
	Description = "Replaces the LCM pull behaviour on this node (dsc-agent)."
	EventSource = "DscAgent"
	// RunArg is the subcommand passed to the binary so the service runs the
	// agent loop.
	RunArg = "run"
)

// Default directories on a node.
const (
	DefaultProgramDir = `C:\Program Files\DscAgent`
	DefaultDataDir    = `C:\ProgramData\DscAgent`
)

// Options carries the install/uninstall parameters.
type Options struct {
	ExePath    string // absolute path to dsc-agent.exe
	ConfigPath string
	ProgramDir string // binary + scripts (Administrators/SYSTEM)
	DataDir    string // config, state, logs, work (SYSTEM/Administrators)
	WorkDir    string // configs, run, modules, tmp
	LogDir     string // agent.log
}
