package engine

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/apply"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/logx"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/mofstore"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// What a run applies: requested configurations, repairs and drift corrections.

// applyAttempts collects what one run tried to apply.
type applyAttempts struct {
	// last is the last apply that reached Start-DscConfiguration, nil when none did.
	last *apply.Result
	// failures counts the configurations that could not be applied; a refusal by
	// the server is not one of them.
	failures int
	// refused is set when the server refused a download (a 4xx: quarantine, gate,
	// pending registration). It means "no new configuration", not a failed node.
	refused bool
	// waiting is set when the MOF is encrypted for another certificate: nothing was
	// tried, the server compiles it again.
	waiting bool
	// repairFailures counts the stored MOFs that failed their integrity check and
	// could not be replaced.
	repairFailures int
	// integrity holds the markers of the stored MOFs that are not trusted.
	integrity []string
	// errors are escaped texts for the Errors of the report.
	errors []string
}

// correctDrift re-applies the stored MOF of the applied configuration after
// verifying it (R3). A MOF that is missing or altered is never applied.
func (e *Engine) correctDrift(ctx context.Context, st *state.State, at *applyAttempts) {
	for _, name := range st.ConfigNames {
		checksum := st.Configs[name].Checksum
		if checksum == "" {
			continue
		}
		if f := e.store().Trusted(*st, name, checksum); f != nil {
			// The next refresh downloads it again.
			at.integrity = append(at.integrity, f.Marker())
			at.errors = append(at.errors, "configuration "+name+": the stored MOF is not trusted ("+f.Reason+"), the drift is not corrected")
			continue
		}
		a, err := e.applyStored(ctx, st, name, checksum, reasonDrift)
		at.note(a, err)
	}
}

// note records an attempt (nil when the apply was never started) and its error.
func (at *applyAttempts) note(a *apply.Result, err error) {
	if a != nil {
		at.last = a
	}
	if err == nil || errors.Is(err, errRebootPending) {
		return
	}
	if downloadRefused(err) {
		at.refused = true
		return
	}
	if errors.Is(err, ErrOtherCertificate) {
		at.waiting = true // execution.ended logged it
		return
	}
	at.failures++
	if a == nil || len(a.Script.Errors) == 0 {
		at.errors = append(at.errors, logx.Escape(err.Error()))
	}
}

// applyRequested first repairs any stored MOF that failed its integrity check
// (R6: the server's checksum is authoritative, so the MOF is downloaded and
// applied again, never taken from the altered copy), then applies the
// configurations the server wants.
func (e *Engine) applyRequested(ctx context.Context, st *state.State, action *ActionResponse) applyAttempts {
	var at applyAttempts
	repaired := map[string]bool{}
	for _, failure := range e.store().Verify(*st) {
		name := failure.Name
		at.integrity = append(at.integrity, failure.Marker())
		if !named(action.Details, name) {
			continue // the server wants another configuration: this one is not applied again
		}
		repaired[name] = true
		a, err := e.applyOne(ctx, st, name, reasonRepair)
		if a != nil {
			at.last = a
		}
		if err != nil && !errors.Is(err, errRebootPending) {
			at.repairFailures++
			at.errors = append(at.errors, logx.Escape(err.Error()))
			e.event(logx.EventIntegrity, logx.LevelError, "integrity", "the stored MOF could not be replaced", map[string]any{
				"config_name": name,
				"error":       logx.Escape(err.Error()),
			})
		}
	}
	for _, d := range action.Details {
		if repaired[d.ConfigurationName] || !e.shouldApply(d) {
			continue
		}
		a, err := e.applyOne(ctx, st, d.ConfigurationName, reasonServer)
		at.note(a, err)
	}
	return at
}

// applyOne downloads, verifies, installs modules for and applies one
// configuration. The attempt is nil when Start-DscConfiguration was never reached.
// On success it records the per-config applied checksum in state
// (R1, F8). On failure at any step after the download it records the failed
// checksum and an escaped error, leaving the applied Checksum untouched.
func (e *Engine) applyOne(ctx context.Context, st *state.State, configName, reason string) (a *apply.Result, err error) {
	// A single job id is shared by every step of this apply attempt: it is the
	// per-run dir name and the audit record id (R5). Pre-declared so even a
	// write/module failure records which job tried and failed.
	jobID := e.newJobID()
	mof, checksum, err := e.Pull.ConfigurationContent(ctx, e.AgentID, configName)
	x := e.newExecution(st, configName, checksum, jobID, reason)
	defer func() {
		if !errors.Is(err, errRebootPending) {
			x.ended(err)
		}
	}()
	if err != nil {
		return nil, downloadError(configName, err)
	}
	if e.CredentialKey != nil {
		if err := e.CredentialKey(ctx, mof); err != nil {
			return nil, fmt.Errorf("configuration %s: %w", configName, err)
		}
	}
	// The checksum was verified by the adapter (fail closed); store the MOF.
	if err := e.store().Save(configName, checksum, mof); err != nil {
		e.recordApplyFailure(st, configName, checksum, jobID, err)
		return nil, err
	}
	if st.Reboot != nil && st.Reboot.Checksum == checksum {
		// The stored copy is fresh again, but the same configuration is not applied
		// twice before the reboot it asked for.
		return nil, errRebootPending
	}
	// Install any modules the MOF requires (F9). A module failure keeps the
	// previous applied configuration and reports; it does not apply.
	if err := e.installModules(ctx, configName, mof); err != nil {
		e.recordApplyFailure(st, configName, checksum, jobID, err)
		return nil, err
	}

	a, err = e.applier(x.started).ApplyMOF(ctx, configName, checksum, jobID)
	x.ended(err) // whatever happens to the state file, this configuration was executed
	if a == nil {
		e.recordApplyFailure(st, configName, checksum, jobID, err)
		return nil, err
	}
	if err != nil {
		e.recordApplyFailure(st, configName, checksum, jobID, err)
		e.noteReboot(st, configName, jobID, a)
		return a, err
	}
	if err = e.recordApplied(st, configName, checksum, jobID); err != nil {
		e.warn("state", "the applied configuration could not be recorded", map[string]any{"config_name": configName, "error": logx.Escape(err.Error())})
	}
	e.noteReboot(st, configName, jobID, a)
	return a, err
}

// applier returns the Applier with the current dependencies of the engine.
func (e *Engine) applier(onStart func()) *apply.Applier {
	a := apply.NewApplier(e.Work, e.Guard, e.Script, e.Log)
	a.OnStart = onStart
	return a
}

// named reports whether the server named this configuration. Without any detail it said
// nothing against the one the node has.
func named(details []ActionDetail, name string) bool {
	return len(details) == 0 || slices.ContainsFunc(details, func(d ActionDetail) bool { return d.ConfigurationName == name })
}

// applyStored applies the stored MOF again and records the outcome.
func (e *Engine) applyStored(ctx context.Context, st *state.State, name, checksum, reason string) (*apply.Result, error) {
	jobID := e.newJobID()
	x := e.newExecution(st, name, checksum, jobID, reason)
	if e.CredentialKey != nil {
		mof, err := os.ReadFile(e.store().Path(name, checksum))
		if err == nil {
			err = e.CredentialKey(ctx, mof)
		}
		if err != nil {
			x.ended(err)
			return nil, fmt.Errorf("configuration %s: %w", name, err)
		}
	}
	a, err := e.applier(x.started).ApplyMOF(ctx, name, checksum, jobID)
	x.ended(err)
	if a == nil {
		return nil, err
	}
	if err != nil {
		e.recordApplyFailure(st, name, checksum, jobID, err)
	} else {
		e.clearFailure(st, name)
	}
	e.noteReboot(st, name, jobID, a)
	return a, err
}

// store returns the MOF store with the current settings of the engine: the policy can
// be reloaded between two runs.
func (e *Engine) store() *mofstore.Store {
	s := mofstore.New(e.Work, e.Signer, e.Now)
	s.Guard, s.Log = e.Guard, e.Log
	s.Keep, s.ServerHost = e.Config.MofRetention, e.serverHost()
	return s
}

// serverHost returns the host of the configured server URL (no scheme, no
// path), used to record where a MOF was pulled from. An unparsable or empty URL
// yields "" so the meta stays truthful rather than carrying partial text.
func (e *Engine) serverHost() string {
	u, err := url.Parse(e.Config.ServerURL)
	if err != nil {
		return ""
	}
	return u.Host
}

// installModules downloads and installs the modules that the MOF needs and that the node
// does not have. With allow_module_overwrite a module already there is replaced. The
// adapter checked the bytes against the checksum of the server (fail closed).
func (e *Engine) installModules(ctx context.Context, configName string, mof []byte) error {
	for _, m := range requiredModules(mof) {
		if !e.Config.Policy.AllowModuleOverwrite && e.Modules.Present(m.Name, m.Version) {
			continue
		}
		if err := e.Modules.Ready(); err != nil {
			return moduleError(m, err) // before the download: it would be useless
		}
		e.info("modules", "install", map[string]any{"module": m.Name, "version": m.Version, "config": configName})
		data, _, err := e.Pull.ModuleContent(ctx, m.Name, m.Version, "")
		if err != nil {
			return moduleError(m, err)
		}
		if _, err := e.Modules.Install(m.Name, m.Version, data, ""); err != nil {
			return moduleError(m, err)
		}
	}
	return nil
}
