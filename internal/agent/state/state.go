// Package state stores the agent's state file: enrolment status, applied
// configuration checksum, and recent run history. Writes are atomic; the file's
// restrictive ACL is inherited from the hardened data directory (so SYSTEM and
// Administrators only, via installer ensureDirs).
package state

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/lcm"
)

// SchemaVersion is the current on-disk state schema.
const SchemaVersion = 2 // +1 for each incompatible change

// RunType identifies what a run did.
const (
	RunTypeRefresh     = "refresh"
	RunTypeConsistency = "consistency"
	// RunTypeResume is the re-apply of the stored configuration after a reboot.
	RunTypeResume = "resume"
)

// RunResult is the outcome of a run.
const (
	ResultOK     = "ok"
	ResultDrift  = "drift"
	ResultFailed = "failed"
	ResultReboot = "reboot"
)

// Values of State.LCMStatus.
const (
	LCMNeutral    = "neutral"
	LCMNotNeutral = "not_neutral"
	LCMUnreadable = "unreadable"
)

// RunInfo is a single recorded run for `dsc-agent status`.
type RunInfo struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
	Type  string    `json:"type"`
	// ConfigName and Checksum are the configuration applied when the run ended.
	ConfigName string `json:"config_name,omitempty"`
	Result     string `json:"result"`
	Checksum   string `json:"checksum"`
	ErrorCode  string `json:"error_code"`
}

// ConfigState records the per-configuration state the agent tracks for one
// bound configuration (R1). It is the replacement for the single, node-wide
// applied-checksum field: a node can be bound to several configurations and must
// track one checksum (and one failure) per configuration.
type ConfigState struct {
	// Checksum is the lowercase hex SHA-256 of the last successfully applied MOF
	// for this configuration. Empty when it was never successfully applied.
	Checksum string `json:"checksum"`
	// AppliedAt is when the checksum was last recorded as applied.
	AppliedAt time.Time `json:"applied_at"`
	// CheckedAt is when a consistency check last found the applied configuration in
	// the desired state. A check that passed after a failed DSC run means that the
	// node is healthy again.
	CheckedAt time.Time `json:"checked_at"`
	// LastFailedChecksum is the checksum of the last MOF that failed to apply,
	// when one is recorded.
	LastFailedChecksum string `json:"last_failed_checksum,omitempty"`
	// LastError is the escaped, capped error for the last failed apply.
	LastError string `json:"last_error,omitempty"`
	// RebootChecksum and RebootCount count the consecutive reboots the agent
	// triggered for one checksum. They outlive the RebootState, which is cleared after
	// each reboot, so a configuration that always asks for one is stopped.
	RebootChecksum string `json:"reboot_checksum,omitempty"`
	RebootCount    int    `json:"reboot_count,omitempty"`
	// Signature is the base64 PKCS1v15 SHA-256 signature over the canonical
	// signed MOF string (brief §7.4, R9). Stored when a signer is available.
	Signature string `json:"signature,omitempty"`
}

// Phases of a RebootState.
const (
	RebootRequested = "requested" // an apply asked for a reboot, nothing was started
	RebootTriggered = "triggered" // the agent asked Windows to restart
)

// RebootState is a reboot that an apply of the agent asked for. It exists from the
// apply until the machine has rebooted; only an apply of the agent creates it.
type RebootState struct {
	JobID          string    `json:"job_id"`
	ConfigName     string    `json:"config_name"`
	Checksum       string    `json:"checksum"`
	Phase          string    `json:"phase"`
	RequestedAt    time.Time `json:"requested_at"`
	BootTimeBefore time.Time `json:"boot_time_before"`
	// Attempts counts the consecutive reboots triggered for this checksum.
	Attempts int `json:"attempts"`
}

// Values of State.Rotation.
const (
	RotationSent     = "sent"     // the server was asked, its answer is not known
	RotationAccepted = "accepted" // the server knows only the new certificate now
)

// CertRef names a certificate of the Windows store. Serial is in hexadecimal.
type CertRef struct {
	Thumbprint string `json:"thumbprint"`
	Serial     string `json:"serial"`
}

// State is the persisted agent state.
type State struct {
	SchemaVersion   int    `json:"schema_version"`
	Enrolled        bool   `json:"enrolled"`
	Enrolment       string `json:"enrolment"` // pending|enrolled|expired
	AgentID         string `json:"agent_id"`
	ConfigHash      string `json:"config_hash"`
	IndicatesReboot bool   `json:"indicates_reboot"`
	// ConfigNames are the configurations the node is bound to, in the order the
	// pull server reported them. Populated/refreshed at each pull; drives the
	// GetDscAction ClientStatus (R1).
	ConfigNames []string `json:"config_names"`
	// Configs holds one checksum/state per bound configuration (R1), keyed by
	// configuration name. It replaces the old single node-wide applied-checksum
	// field.
	Configs map[string]ConfigState `json:"configs"`
	// LCMPrevious holds the LCM settings captured before the agent neutralised
	// the LCM, so `dsc-agent lcm restore` and uninstall can reverse it (WP8). Only
	// `dsc-agent lcm neutralise` writes it, and never over a saved value.
	LCMPrevious *lcm.Settings `json:"lcm_previous,omitempty"`
	// LCMStatus is what the last check of the LCM saw: neutral, not_neutral or
	// unreadable; empty when it was never checked.
	LCMStatus string `json:"lcm_status,omitempty"`
	// WindowsCert is the thumbprint of the agent certificate in LocalMachine\My, set
	// by "dsc-agent cert install"; the LCM then decrypts credentials with it.
	WindowsCert string `json:"windows_cert,omitempty"`
	// FormerCert is the certificate before the last rotation. It is still in the
	// Windows store: the applied configuration can be encrypted for it.
	FormerCert CertRef `json:"former_cert,omitzero"`
	// Rotation is how far a certificate rotation went, empty when there is none.
	Rotation string `json:"rotation,omitempty"`
	// Reboot is the reboot in progress, nil when there is none.
	Reboot *RebootState `json:"reboot,omitempty"`
	// ReportedSwitch records that the lcm-to-agent-switch event was already added
	// to a report, so it is only sent once (brief WP4 / SendReport marker).
	ReportedSwitch bool `json:"reported_switch"`
	// ReportedOutcome identifies the outcome in the last report with a status entry
	// that the server received at ReportedAt; empty when that is not known. An idle
	// refresh with the same outcome does not send its entry again.
	ReportedOutcome string    `json:"reported_outcome,omitempty"`
	ReportedAt      time.Time `json:"reported_at"`
	LastRun         RunInfo   `json:"last_run"`
	Runs            []RunInfo `json:"runs"`
}

// Store persists State to a single file.
//
// A caller that changes the state uses Update and touches only the fields it owns:
// the engine owns ConfigNames, Configs, LastRun, Runs, ReportedSwitch,
// ReportedOutcome, ReportedAt and Reboot; the CLI and the service code outside the
// engine own everything else.
type Store struct {
	path     string
	mu       sync.Mutex
	lockWait time.Duration
}

// NewStore returns a Store reading/writing path.
func NewStore(path string) *Store { return &Store{path: path, lockWait: lockWait} }

// Path returns the path of the state file.
func (s *Store) Path() string { return s.path }

// Default returns a fresh, valid State.
func Default() State {
	return State{SchemaVersion: SchemaVersion, Enrolment: "pending", Configs: map[string]ConfigState{}}
}

// BoundConfigs returns the bound configuration names, or an empty slice. It is a
// nil-safe accessor so callers can iterate without checking for nil.
func (s State) BoundConfigs() []string {
	if s.ConfigNames == nil {
		return nil
	}
	return s.ConfigNames
}

// AppliedChecksumOf returns the applied checksum for a single configuration name,
// or "" when that configuration is not bound or was never applied.
func (s State) AppliedChecksumOf(name string) string {
	return s.Configs[name].Checksum
}

// Load reads the state file, returning Default() when it does not exist yet. It takes
// no inter-process lock: the file is replaced by a rename, so a reader always sees a
// complete state.
func (s *Store) Load() (State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, migrated, err := s.read()
	if err != nil || !migrated {
		return st, err
	}
	// Write the migrated state back, from what is on disk once the lock is held.
	if err := s.change(func(*State) error { return nil }); err != nil {
		return State{}, err
	}
	return st, nil
}

// Save replaces the whole state. Only tests and the first creation of the file need
// it: a program that may run next to another one uses Update.
func (s *Store) Save(st State) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.change(func(cur *State) error { *cur = st; return nil })
}

// Update loads, applies fn and saves the result in one locked step.
func (s *Store) Update(fn func(*State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.change(fn)
}

// change is the read-change-write cycle under the inter-process lock.
func (s *Store) change(fn func(*State) error) error {
	release, err := s.lock()
	if err != nil {
		return err
	}
	defer release()
	st, _, err := s.read()
	if err != nil {
		return err
	}
	if err := fn(&st); err != nil {
		return err
	}
	if st.SchemaVersion == 0 {
		st.SchemaVersion = SchemaVersion
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("state: marshal: %w", err)
	}
	return s.write(data)
}

// read decodes the state file and migrates it in memory; migrated tells whether the
// file is of an older schema.
func (s *Store) read() (st State, migrated bool, err error) {
	data, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		return Default(), false, nil
	}
	if err != nil {
		return State{}, false, err
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return State{}, false, fmt.Errorf("state: decode: %w", err)
	}
	if st.SchemaVersion == 0 {
		st.SchemaVersion = SchemaVersion
	}
	if st.SchemaVersion > SchemaVersion {
		return State{}, false, fmt.Errorf("state: written by a newer agent (schema %d, want <= %d)", st.SchemaVersion, SchemaVersion)
	}
	if st.SchemaVersion < SchemaVersion {
		// 1 -> 2: the node-wide applied_checksum is replaced by the per-configuration
		// Configs map, which starts empty: the next cycle pulls and applies again.
		// There is no installed base of schema 1.
		st.Configs = map[string]ConfigState{}
		st.SchemaVersion = SchemaVersion
		migrated = true
	}
	return st, migrated, nil
}

func (s *Store) write(data []byte) error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("state: create dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".state-*.tmp")
	if err != nil {
		return fmt.Errorf("state: create temp: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("state: write temp: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("state: sync temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("state: close temp: %w", err)
	}
	// On Windows the rename fails while another process reads the file: try again for a
	// moment. The old file is never removed first: a reader would take a missing file
	// for a new node.
	for i := 0; ; i++ {
		err := os.Rename(tmpName, s.path)
		if err == nil {
			break
		}
		if i >= renameRetries {
			return fmt.Errorf("state: rename: %w", err)
		}
		time.Sleep(lockRetry)
	}
	// The state file's restrictive ACL is inherited from the hardened data
	// directory (applied by installer ensureDirs with OICI propagation); it is
	// not re-applied per file here so the write stays compatible with the
	// directory-level protection and with unit tests.
	return nil
}
