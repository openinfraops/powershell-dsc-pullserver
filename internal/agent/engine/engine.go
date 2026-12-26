// Package engine orchestrates a run: pull, download, install modules, apply,
// collect, report, and the consistency check (WP7).
package engine

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/apply"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/dscpm"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/logx"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/modules"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/mofstore"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/paths"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/report"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// Puller performs the pull-related MS-DSCPM calls. It is satisfied by
// *dscpm.Client and is an interface here so the engine can be tested with fakes.
type Puller interface {
	// GetDscAction asks whether the node must apply a configuration.
	GetDscAction(ctx context.Context, agentID string, statuses []ClientStatus) (*ActionResponse, error)
	// ConfigurationContent downloads the MOF for a configuration and returns the
	// verified SHA-256 checksum alongside the bytes. A checksum failure is an
	// error (fail closed): the caller must not use or store the download.
	ConfigurationContent(ctx context.Context, agentID, configName string) (data []byte, checksum string, err error)
	// ModuleContent downloads a module zip and returns the verified checksum.
	ModuleContent(ctx context.Context, moduleName, moduleVersion, checksum string) (data []byte, verifiedChecksum string, err error)
	// SendReport posts a run report.
	SendReport(ctx context.Context, agentID string, report report.WireReport) error
}

// ClientStatus is one configuration the node already has (its checksum).
type ClientStatus struct {
	Checksum          string
	ChecksumAlgorithm string
	ConfigurationName string
}

// ActionResponse is the GetDscAction answer.
type ActionResponse struct {
	NodeStatus string
	Details    []ActionDetail
}

// ActionDetail is one configuration's status.
type ActionDetail struct {
	ConfigurationName string
	Status            string
}

// Scripter runs the embedded PowerShell scripts (satisfied by *psrun.Runner).
type Scripter interface {
	// Apply applies the MOF in the per-run directory (run\<jobId>) and returns
	// the real run result. It never fabricates success: a non-zero exit or a
	// non-success Status is surfaced (review F3).
	Apply(ctx context.Context, runDir string) (ApplyResult, error)
	// TestState runs the consistency check. An error means that the check could not
	// run, which is not the same as a drift.
	TestState(ctx context.Context) (TestResult, error)
	// Report returns the last DSC run of the node.
	Report(ctx context.Context) (RunStatus, error)
}

// ApplyResult is what the apply script returned.
type ApplyResult = apply.ScriptResult

// Resource is one resource of a check, as the script returns it.
type Resource = report.Resource

// TestResult is the outcome of a consistency check that ran.
type TestResult struct {
	InDesiredState             bool
	ResourcesInDesiredState    []Resource
	ResourcesNotInDesiredState []Resource
}

// RunStatus is the last DSC run as the node reports it. Status is empty when the
// history is empty.
type RunStatus struct {
	JobId           string
	Status          string
	RebootRequested bool
	Errors          []string
	StatusData      []string
}

// ModuleInstaller installs module zips (satisfied by *modules.Installer).
type ModuleInstaller interface {
	Install(name, version string, zipBytes []byte, expectedChecksum string) (modules.Installed, error)
	// Present reports whether this version is already on the node.
	Present(name, version string) bool
	// Ready fails when PowerShell would not find what Install puts there.
	Ready() error
}

// StateStore persists agent state (satisfied by *state.Store).
type StateStore interface {
	Load() (state.State, error)
	Update(fn func(*state.State) error) error
}

// Engine orchestrates a single refresh or consistency run. It is constructed
// with its dependencies so unit tests can drive the whole flow without Windows
// or a live pull server.
type Engine struct {
	AgentID string
	Config  config.Config
	// Work is the on-disk layout (brief §7.4). It is the single source of the
	// tmp/configs/run/modules paths.
	Work    *paths.Layout
	Guard   paths.Guard
	Pull    Puller
	Script  Scripter
	Modules ModuleInstaller
	State   StateStore
	Log     *logx.Logger
	Now     func() time.Time
	// NewJobID returns a fresh correlation id for a run (a UUID). Injectable for
	// tests; nil uses a crypto/rand UUID.
	NewJobID func() string
	// AgentVers is the agent version, placed in the DscAgent report marker.
	AgentVers string

	// Signer signs and verifies the applied configurations (brief 7.4, R9). When it is
	// nil each report says so, and a configuration that has a signature is not trusted.
	Signer mofstore.MofSigner
	// signerProblem: in this run nothing could be signed or verified.
	signerProblem bool

	// Reboot restarts the machine and gives its boot time (F11). When nil no reboot
	// is performed or detected.
	Reboot RebootHandler
	// LCM gives the LCMState a resume waits for. When nil it does not wait.
	LCM LCMStater
	// CredentialKey is called before a MOF is applied: it makes the LCM use the
	// certificate that reads its credentials, or returns ErrOtherCertificate.
	CredentialKey func(ctx context.Context, mof []byte) error
	// Disk reads the free space before a download. When nil it is not checked.
	Disk DiskReader
	// Sleep is the wait of the engine. Injectable for tests.
	Sleep func(ctx context.Context, d time.Duration) error
	// seenReboot is the job id of the last reboot that was logged as performed.
	seenReboot string
}

// New returns an Engine bound to agentID with the given dependencies. The bound
// configuration names are read from the StateStore at each run (R1); they are
// not a constructor parameter.
func New(agentID string, cfg config.Config, work *paths.Layout, pull Puller, script Scripter, mods ModuleInstaller, st StateStore, log *logx.Logger) *Engine {
	return &Engine{
		AgentID:  agentID,
		Config:   cfg,
		Work:     work,
		Guard:    paths.NoopGuard(),
		Pull:     pull,
		Script:   script,
		Modules:  mods,
		State:    st,
		Log:      log,
		Now:      time.Now,
		NewJobID: newGUID,
		Sleep:    sleep,
	}
}

// ErrNotEnrolled is returned when Run is called before the agent is enrolled.
var ErrNotEnrolled = errors.New("engine: agent is not enrolled")

// Run performs one refresh: query the pull server, download and apply any
// changed configuration, then report. It records the outcome in state.
func (e *Engine) Run(ctx context.Context) error {
	return e.performRun(ctx, state.RunTypeRefresh)
}

// RunConsistency performs one consistency check: test the node state and, in
// ApplyAndAutoCorrect mode, apply on drift. It records the outcome in state.
func (e *Engine) RunConsistency(ctx context.Context) error {
	return e.performRun(ctx, state.RunTypeConsistency)
}

// performRun loads state, ensures enrolment and dispatches to the refresh or
// consistency body. It records the run in state on every exit path.
func (e *Engine) performRun(ctx context.Context, runType string) error {
	st, err := e.State.Load()
	if err != nil {
		return fmt.Errorf("engine: load state: %w", err)
	}
	if !st.Enrolled {
		return ErrNotEnrolled
	}

	// The machine may have rebooted since the last run: with ContinueConfiguration the
	// stored configuration comes first.
	if handled, err := e.afterReboot(ctx, &st); handled || err != nil {
		return err
	}

	start := e.Now()
	jobID := e.newJobID()
	e.beginRun(&st, runType, start)
	if runType == state.RunTypeConsistency {
		err = e.runConsistency(ctx, &st, jobID, start)
	} else {
		err = e.runRefresh(ctx, &st, jobID, start)
	}
	err = e.noteRun(&st, err)
	e.rebootIfRequested(ctx, &st)
	return err
}

// beginRun starts the record of a run.
func (e *Engine) beginRun(st *state.State, runType string, start time.Time) {
	st.LastRun = state.RunInfo{Type: runType, Start: start, ConfigName: boundName(st), Checksum: recordedChecksum(st), Result: state.ResultOK}
	e.signerProblem = e.Signer == nil
	if e.Signer == nil {
		e.event(logx.EventCertProblem, logx.LevelWarn, "sign", "no signer: the applied configuration is checked by its hash only", nil)
	}
}

// runRefresh handles a pull cycle.
func (e *Engine) runRefresh(ctx context.Context, st *state.State, jobID string, start time.Time) error {
	statuses := e.currentStatuses(*st)
	action, err := e.Pull.GetDscAction(ctx, e.AgentID, statuses)
	if err != nil {
		if serverRefused(err) {
			e.warn("pull", "server refused pull", map[string]any{"http_status": dscpm.HTTPStatus(err)})
			st.LastRun.ErrorCode = "server_refused"
		} else {
			e.event(logx.EventServerUnreachable, logx.LevelWarn, "pull", "server unreachable", map[string]any{"error": logx.Escape(err.Error())})
		}
		return fmt.Errorf("engine: get dsc action: %w", err)
	}
	if action == nil {
		return errors.New("engine: nil action response")
	}

	// Validate the names the server wants to talk about before touching any state
	// (R1): an invalid name means the server (or a MITM) is not trustworthy, so
	// nothing is changed and nothing is downloaded.
	if err := validateActionNames(action); err != nil {
		return err
	}
	if several(action.Details) {
		return e.refuseSeveral(ctx, st, jobID, start, state.RunTypeRefresh)
	}
	if len(action.Details) > 0 {
		e.bind(st, action.Details[0])
		if err := e.saveState(st); err != nil {
			return fmt.Errorf("engine: update bound configs: %w", err)
		}
	} else {
		// No configuration details: keep the current state and report a heartbeat.
		e.warn("pull", "server returned no configuration details", nil)
	}

	at := e.applyRequested(ctx, st, action)
	out := e.refreshOutcome(ctx, st, at)

	// Always report, even when nothing was applied, so the server sees the node.
	rep := e.buildRunReport(st, jobID, start, &out, at, unknownStatusValues(action.Details))
	if at.last == nil {
		rep = e.withoutKnownEntry(st, rep)
	}
	if err := e.sendReport(ctx, st, rep); err != nil {
		return fmt.Errorf("engine: send report: %w", err)
	}
	return e.recordOutcome(st, out)
}

// runConsistency handles a consistency cycle per the configuration mode (R3).
func (e *Engine) runConsistency(ctx context.Context, st *state.State, jobID string, start time.Time) error {
	// ApplyOnly never runs a consistency check (R3). If the scheduler calls it
	// anyway it is a defensive no-op: no report, no apply.
	if e.Config.Policy.ConfigurationMode == "ApplyOnly" {
		e.debug("consistency", "ApplyOnly: consistency check skipped", nil)
		return nil
	}
	if len(st.ConfigNames) > 1 {
		return e.refuseSeveral(ctx, st, jobID, start, state.RunTypeConsistency)
	}
	var at applyAttempts
	out := e.checkOutcome(ctx, st, &at)
	rep := e.buildConsistencyReport(st, jobID, start, &out, at)
	if err := e.sendReport(ctx, st, rep); err != nil {
		return fmt.Errorf("engine: send report: %w", err)
	}
	return e.recordOutcome(st, out)
}

// recordApplied records a successful apply: the meta.json files, the checksum and
// its signature in the state, and the retention of the older versions.
func (e *Engine) recordApplied(st *state.State, configName, checksum, jobID string) error {
	// On a successful apply the previous applied version is superseded (R5) and
	// this version is recorded as applied.
	previous := st.Configs[configName].Checksum
	if previous != "" && previous != checksum {
		_ = e.store().MarkStatus(configName, previous, mofstore.MetaStatusSuperseded)
	}
	e.store().MarkApplied(configName, checksum, jobID)

	// F8: only a successful apply advances the per-config checksum, clears the
	// recorded failure and stamps the time (R1).
	sig := e.sign(configName, checksum, st.AgentID)
	now := e.Now()
	old := st.Configs[configName]
	st.Configs[configName] = state.ConfigState{
		Checksum: checksum, AppliedAt: now, Signature: sig,
		RebootChecksum: old.RebootChecksum, RebootCount: old.RebootCount,
	}
	track(st, configName) // the end of a switch: only now is the former one forgotten
	if err := e.saveState(st); err != nil {
		return fmt.Errorf("record applied checksum: %w", err)
	}
	// Retention: keep only the last MofRetention versions (brief §7.4).
	return e.store().Retain(*st)
}

// sign returns the signature of an applied configuration (brief 7.4, R9), or "" when it
// cannot be made: the report then says signer_unavailable.
func (e *Engine) sign(configName, checksum, agentID string) string {
	if e.Signer == nil {
		return ""
	}
	payload, err := mofstore.MofSignaturePayload(configName, checksum, agentID)
	if err == nil {
		var sig string
		if sig, err = e.Signer.Sign(payload); err == nil {
			return sig
		}
	}
	e.signerProblem = true
	e.event(logx.EventCertProblem, logx.LevelError, "sign", "the applied configuration could not be signed", map[string]any{
		"config_name": configName, "error": logx.Escape(err.Error()),
	})
	return ""
}

// recordApplyFailure records a per-config failure after a download: the failed
// checksum and an escaped error (rule 8), and the version's meta.json is marked
// failed (R5). It leaves the applied Checksum untouched so a failed apply never
// silently "succeeds" (R1, F8).
func (e *Engine) recordApplyFailure(st *state.State, configName, checksum, jobID string, cause error) {
	e.updateConfig(st, configName, func(c *state.ConfigState) {
		c.LastFailedChecksum = checksum
		c.LastError = logx.Escape(cause.Error())
	})
	e.store().MarkFailed(configName, checksum, jobID, cause)
}

// clearFailure forgets the recorded failure of the applied configuration.
func (e *Engine) clearFailure(st *state.State, name string) {
	e.updateConfig(st, name, func(c *state.ConfigState) {
		if c.LastFailedChecksum == c.Checksum {
			c.LastFailedChecksum, c.LastError = "", ""
		}
	})
}

// recordCheckPassed notes that a check found the node in the desired state.
func (e *Engine) recordCheckPassed(st *state.State) {
	now := e.Now()
	for _, name := range st.ConfigNames {
		e.updateConfig(st, name, func(c *state.ConfigState) { c.CheckedAt = now })
		e.clearFailure(st, name)
	}
}

// updateConfig changes the state of one configuration in memory and on disk.
func (e *Engine) updateConfig(st *state.State, name string, fn func(*state.ConfigState)) {
	c := st.Configs[name]
	fn(&c)
	st.Configs[name] = c
	if err := e.saveState(st); err != nil {
		e.warn("state", "cannot save the state", map[string]any{"error": err.Error()})
	}
}

// noteRun records the run outcome in state (last run + history) and returns a
// non-nil error when the run failed.
func (e *Engine) noteRun(st *state.State, runErr error) error {
	st.LastRun.End = e.Now()
	if runErr != nil {
		if st.LastRun.Result == state.ResultOK || st.LastRun.Result == "" {
			st.LastRun.Result = state.ResultFailed
		}
		// Preserve a specific error code set by the run body (e.g. a
		// server_refused pull from R4); only default to "engine" when none was set.
		if st.LastRun.ErrorCode == "" {
			st.LastRun.ErrorCode = "engine"
		}
	}
	st.Runs = append(st.Runs, st.LastRun)
	if len(st.Runs) > 50 {
		st.Runs = st.Runs[len(st.Runs)-50:]
	}
	if err := e.saveState(st); err != nil {
		return fmt.Errorf("engine: save state: %w", err)
	}
	return runErr
}

// saveState writes the fields the engine owns, and only these: a command (lcm
// neutralise, lcm restore, enroll) can change the others during a run, among them
// LCMPrevious, the only copy of the former LCM settings (F13).
func (e *Engine) saveState(st *state.State) error {
	return e.State.Update(func(s *state.State) error {
		s.ConfigNames, s.Configs = st.ConfigNames, st.Configs
		s.LastRun, s.Runs = st.LastRun, st.Runs
		s.ReportedSwitch, s.Reboot = st.ReportedSwitch, st.Reboot
		s.ReportedOutcome, s.ReportedAt = st.ReportedOutcome, st.ReportedAt
		return nil
	})
}

// RunTimeout returns the per-run timeout, derived from the configured policy
// (refresh interval, floored at 10 minutes) so a slow LCM apply is bounded but
// never shorter than a sensible minimum. WP7.
func (e *Engine) RunTimeout() time.Duration {
	base := time.Duration(e.Config.Policy.RefreshIntervalMinutes) * time.Minute
	if base < 10*time.Minute {
		base = 10 * time.Minute
	}
	return base
}

// newJobID returns a fresh job id (injectable for tests).
func (e *Engine) newJobID() string {
	if e.NewJobID != nil {
		return e.NewJobID()
	}
	return newGUID()
}

// info logs a best-effort message.
func (e *Engine) info(phase, msg string, extra map[string]any) {
	if e.Log != nil {
		e.Log.Info(phase, msg, extra)
	}
}

// debug logs a best-effort debug message.
func (e *Engine) debug(phase, msg string, extra map[string]any) {
	if e.Log != nil {
		e.Log.Debug(phase, msg, extra)
	}
}

// event logs a message with an explicit event ID.
func (e *Engine) event(id logx.EventID, level logx.Level, phase, msg string, extra map[string]any) {
	if e.Log != nil {
		e.Log.Event(id, level, phase, msg, extra)
	}
}

// warn logs a best-effort warning (warnings/errors also reach the event log).
func (e *Engine) warn(phase, msg string, extra map[string]any) {
	if e.Log != nil {
		e.Log.Warn(phase, msg, extra)
	}
}

// newGUID returns a random RFC-4122 v4 UUID string.
func newGUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", time.Now().UnixNano(), 0, 0, 0, 0)
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
