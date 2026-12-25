package mofstore

import (
	"encoding/json"
	"os"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/logx"
)

// MofMeta status values (brief §7.4). Each downloaded version of a
// configuration carries a meta.json next to its MOF recording how it got there
// and what became of it.
const (
	// MetaStatusDownloaded: the MOF was downloaded, verified and written. It is
	// the initial state before an apply is attempted.
	MetaStatusDownloaded = "downloaded"
	// MetaStatusApplied: this version was applied successfully.
	MetaStatusApplied = "applied"
	// MetaStatusFailed: applying (or a post-download step) failed for this
	// version; the previous applied configuration is kept.
	MetaStatusFailed = "failed"
	// MetaStatusSuperseded: a newer version was applied and replaced this one.
	MetaStatusSuperseded = "superseded"
)

// MetaAlgorithm is the checksum algorithm recorded for every MOF. The server
// always signs with SHA-256; the run-copy integrity check re-verifies it.
const MetaAlgorithm = "SHA-256"

// MofMeta is the audit record stored as configs\<name>\<checksum>\meta.json.
type MofMeta struct {
	Checksum     string    `json:"checksum"`
	Algorithm    string    `json:"algorithm"`
	Size         int64     `json:"size"`
	DownloadedAt time.Time `json:"downloaded_at"`
	ServerHost   string    `json:"server_host"`
	Status       string    `json:"status"`
	JobID        string    `json:"job_id,omitempty"`
	Error        string    `json:"error,omitempty"`
}

// writeMeta records the download of a verified MOF: it writes a meta.json
// (status downloaded) next to the MOF. It is part of the atomic Save step.
func (s *Store) writeMeta(configName, checksum string, mof []byte) error {
	metaPath, err := s.Layout.MetaPath(configName, checksum)
	if err != nil {
		return err
	}
	meta := MofMeta{
		Checksum:     checksum,
		Algorithm:    MetaAlgorithm,
		Size:         int64(len(mof)),
		DownloadedAt: s.Now(),
		ServerHost:   s.ServerHost,
		Status:       MetaStatusDownloaded,
	}
	return writeMetaJSON(metaPath, meta)
}

// updateMeta reads the meta.json for a version, applies mutate and writes it
// back. A missing meta is tolerated (e.g. a version created before R5) so the
// caller can still record a lifecycle transition without failing the run.
func (s *Store) updateMeta(configName, checksum string, mutate func(*MofMeta)) {
	metaPath, err := s.Layout.MetaPath(configName, checksum)
	if err != nil {
		return
	}
	meta, err := readMetaJSON(metaPath)
	if err != nil {
		return
	}
	mutate(&meta)
	_ = writeMetaJSON(metaPath, meta)
}

// MarkApplied records that a version was applied successfully in run
// jobID.
func (s *Store) MarkApplied(configName, checksum, jobID string) {
	s.updateMeta(configName, checksum, func(m *MofMeta) {
		m.Status = MetaStatusApplied
		m.JobID = jobID
		m.Error = ""
	})
}

// MarkFailed records that applying a version failed (the previous
// applied configuration is kept). The error is escaped before it is stored.
func (s *Store) MarkFailed(configName, checksum, jobID string, cause error) {
	s.updateMeta(configName, checksum, func(m *MofMeta) {
		m.Status = MetaStatusFailed
		m.JobID = jobID
		m.Error = logx.Escape(cause.Error())
	})
}

// MarkStatus records a status that needs nothing else, such as superseded: a newer
// version was applied and replaced this one. The record is best-effort, like the
// other ones: the error is only about the name or the checksum.
func (s *Store) MarkStatus(configName, checksum, status string) error {
	if _, err := s.Layout.MetaPath(configName, checksum); err != nil {
		return err
	}
	s.updateMeta(configName, checksum, func(m *MofMeta) { m.Status = status })
	return nil
}

// ReadMeta loads the meta.json for a version. It returns an error if the
// record is absent or malformed.
func (s *Store) ReadMeta(configName, checksum string) (MofMeta, error) {
	metaPath, err := s.Layout.MetaPath(configName, checksum)
	if err != nil {
		return MofMeta{}, err
	}
	return readMetaJSON(metaPath)
}

func readMetaJSON(path string) (MofMeta, error) {
	var m MofMeta
	data, err := os.ReadFile(path)
	if err != nil {
		return MofMeta{}, err
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return MofMeta{}, err
	}
	return m, nil
}

func writeMetaJSON(path string, m MofMeta) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o600)
}
