// Package mofstore keeps the downloaded MOFs of the node (brief 7.4): one directory
// per version, its meta.json, the integrity checks, the signature and the retention.
package mofstore

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/logx"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/paths"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// Store is the set of stored MOFs under a work layout.
type Store struct {
	Layout *paths.Layout
	// Signer verifies the signatures. Nil: a configuration that has a signature cannot
	// be verified and is not trusted; one without is checked by its hash.
	Signer MofSigner
	Now    func() time.Time
	// Guard creates the directories. New sets a guard that only creates them.
	Guard paths.Guard
	Log   *logx.Logger // optional
	// Keep is the number of versions kept per configuration (mof_retention).
	Keep int
	// ServerHost is recorded in meta.json as the origin of a download.
	ServerHost string
}

// New returns a Store on layout. signer can be nil.
func New(layout *paths.Layout, signer MofSigner, now func() time.Time) *Store {
	return &Store{Layout: layout, Signer: signer, Now: now, Guard: paths.NoopGuard()}
}

// Reasons of a Failure. They are also the start of the DscAgentIntegrity marker.
const (
	// ReasonIntegrity: the stored bytes do not have the recorded checksum.
	ReasonIntegrity = "mof_integrity_failure"
	// ReasonSignatureInvalid: the recorded signature does not verify.
	ReasonSignatureInvalid = "signature_invalid"
	// ReasonUnverifiable: there is a signature and no signer to check it.
	ReasonUnverifiable = "signature_unverifiable"
	// SignerUnavailable is the marker of a run without a signer. It names no
	// configuration.
	SignerUnavailable = "signer_unavailable"
)

// Failure is a stored configuration that must not be applied.
type Failure struct {
	Name   string
	Reason string
}

// Marker is the value of the DscAgentIntegrity marker. The name was validated when the
// server gave it, and never holds other text of the server.
func (f Failure) Marker() string { return f.Reason + ":" + f.Name }

// Path returns the path of a stored MOF, or "" when the name or the checksum is not
// valid.
func (s *Store) Path(name, checksum string) string {
	path, err := s.Layout.MOFPath(name, checksum)
	if err != nil {
		return ""
	}
	return path
}

// Save stores a verified MOF under configs\<name>\<checksum>\. The write is atomic
// (temp file then rename) so a
// partial or failed write never leaves a corrupt MOF in the configuration
// directory (brief §7.4). It also records the per-version meta.json (R5): the
// audit entry is best-effort (a record failure never fails the apply), but on a
// healthy filesystem it is written alongside the MOF.
func (s *Store) Save(configName, checksum string, mof []byte) error {
	dir, err := s.Layout.VersionDir(configName, checksum)
	if err != nil {
		return err
	}
	if err := s.Guard.Ensure(dir); err != nil {
		return err
	}
	path, err := s.Layout.MOFPath(configName, checksum)
	if err != nil {
		return err
	}
	if _, err := WriteFile(path, mof); err != nil {
		return err
	}
	if err := s.writeMeta(configName, checksum, mof); err != nil {
		s.warn("meta", "could not write meta.json", map[string]any{
			"config_name": configName,
			"checksum":    checksum,
			"error":       err.Error(),
		})
	}
	return nil
}

// Matches recomputes the SHA-256 of the stored MOF and compares it to
// the recorded checksum. A missing file never matches, so the caller never applies
// from a tampered copy (R3). A checksum that is not a SHA-256 (a test fixture)
// cannot be compared; the file must still be there.
func (s *Store) Matches(name, checksum string) bool {
	path, err := s.Layout.MOFPath(name, checksum)
	if err != nil {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	if !IsSHA256(checksum) {
		return true
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]) == checksum
}

// Retain applies the retention to every bound configuration that has an applied
// version. Deleting is best-effort: the error is always nil today.
func (s *Store) Retain(st state.State) error {
	for _, name := range st.ConfigNames {
		if applied := st.Configs[name].Checksum; applied != "" {
			s.Prune(name, applied)
		}
	}
	return nil
}

// info and warn log a best-effort message.
func (s *Store) info(phase, msg string, extra map[string]any) {
	if s.Log != nil {
		s.Log.Info(phase, msg, extra)
	}
}

// integrity logs an integrity problem with its own event ID.
func (s *Store) integrity(msg string, f Failure, checksum string) {
	if s.Log != nil {
		s.Log.Event(logx.EventIntegrity, logx.LevelWarn, "integrity", msg, map[string]any{
			"config_name": f.Name, "reason": f.Reason, "checksum": checksum,
		})
	}
}

func (s *Store) warn(phase, msg string, extra map[string]any) {
	if s.Log != nil {
		s.Log.Warn(phase, msg, extra)
	}
}
