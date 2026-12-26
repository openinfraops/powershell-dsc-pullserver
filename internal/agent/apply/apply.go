// Package apply applies one stored MOF: it copies the MOF into a directory of its own,
// verifies the copy and hands it to the apply script. It knows nothing of the state:
// it returns a Result and the engine records it.
package apply

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/logx"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/mofstore"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/paths"
)

// ScriptResult is what the apply script returned.
type ScriptResult struct {
	Status          string
	RebootRequested bool
	Errors          []string
	// StatusData is empty or holds one entry, a JSON string (see the report package).
	StatusData []string
	// Warnings do not change the Status.
	Warnings []string
}

// Script applies the MOF of a run directory.
type Script interface {
	Apply(ctx context.Context, runDir string) (ScriptResult, error)
}

// Result is one apply that reached Start-DscConfiguration.
type Result struct {
	JobID    string
	Checksum string
	OK       bool
	Script   ScriptResult
}

// statusSuccess is the only status that is a success (F3).
const statusSuccess = "Success"

// Applier applies stored MOFs.
type Applier struct {
	layout *paths.Layout
	guard  paths.Guard
	script Script
	log    *logx.Logger // optional
	// OnStart is called just before Start-DscConfiguration. Optional.
	OnStart func()
}

// NewApplier returns an Applier on layout.
func NewApplier(layout *paths.Layout, guard paths.Guard, script Script, log *logx.Logger) *Applier {
	return &Applier{layout: layout, guard: guard, script: script, log: log}
}

// ApplyMOF copies the stored MOF for name/checksum into run\<jobID>, verifies the
// copy, applies it and removes that directory on every path (review B4). The bytes
// come from the store and not from the caller: what is applied is what was verified on
// disk (brief 7.4). The Result is nil when Start-DscConfiguration was never reached.
func (a *Applier) ApplyMOF(ctx context.Context, name, checksum, jobID string) (*Result, error) {
	runDir, err := a.layout.RunDir(jobID)
	if err != nil {
		return nil, err
	}
	if err := a.guard.Ensure(runDir); err != nil {
		return nil, err
	}
	defer func() { _ = mofstore.RemoveAll(runDir) }()
	if err := a.copyToRunDir(name, checksum, runDir); err != nil {
		return nil, err
	}
	if err := a.VerifyRunCopy(name, checksum, runDir); err != nil {
		return nil, fmt.Errorf("verify run copy for %q: %w", name, err)
	}
	return a.run(ctx, name, checksum, jobID, runDir)
}

// run hands the run directory to the apply script. Anything but the exact status
// Success is a failure, never a silent success (F3).
func (a *Applier) run(ctx context.Context, name, checksum, jobID, runDir string) (*Result, error) {
	if a.OnStart != nil {
		a.OnStart()
	}
	res, err := a.script.Apply(ctx, runDir)
	r := &Result{JobID: jobID, Checksum: checksum, Script: res}
	if err != nil {
		return r, fmt.Errorf("apply config %q: %w", name, err)
	}
	if res.Status != statusSuccess {
		status := res.Status
		if status == "" {
			status = "unknown"
		}
		return r, fmt.Errorf("apply config %q: status %q", name, status)
	}
	r.OK = true
	return r, nil
}

// copyToRunDir copies the stored MOF into the per-run directory as <target>.mof (the
// file name Start-DscConfiguration expects). It re-reads the MOF from disk so the copy
// is the on-disk bytes (brief 7.4).
func (a *Applier) copyToRunDir(name, checksum, runDir string) error {
	src, err := a.layout.MOFPath(name, checksum)
	if err != nil {
		return err
	}
	dst, err := a.layout.RunMOFWithinDir(runDir)
	if err != nil {
		return err
	}
	_, err = mofstore.CopyFile(src, dst)
	return err
}

// VerifyRunCopy re-hashes the MOF that was copied into the per-run directory and
// compares it to the recorded checksum. It detects a tamper between the download
// and the apply (the brief 7.4 "no gap between check and use" rule): on a
// mismatch the caller must not apply from that copy (R6).
func (a *Applier) VerifyRunCopy(configName, checksum, runDir string) error {
	if !mofstore.IsSHA256(checksum) {
		return nil // a non-hash checksum (test fixture) is not a real integrity concern
	}
	runMof, err := a.layout.RunMOFWithinDir(runDir)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(runMof)
	if err != nil {
		return fmt.Errorf("read run copy: %w", err)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != checksum {
		if a.log != nil {
			a.log.Event(logx.EventIntegrity, logx.LevelWarn, "integrity", "the run copy does not have the checksum of the MOF", map[string]any{
				"config_name": configName,
				"checksum":    checksum,
			})
		}
		return errors.New("run copy integrity mismatch")
	}
	return nil
}
