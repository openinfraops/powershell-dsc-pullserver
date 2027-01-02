package store

import (
	"database/sql"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/service"
)

// A credential that PowerShell encrypts for the certificate of the node.
var mofCredential = regexp.MustCompile(`(?s)-----BEGIN CMS-----.*?-----END CMS-----`)

// sameMOFButCredentials reports whether two MOFs only differ by their encrypted
// credentials, and by the date of their compilation. The value of a password cannot be
// compared: the caller must know that both come from the same commit.
func sameMOFButCredentials(a, b []byte) bool {
	clear := func(mof []byte) string {
		return mofCredential.ReplaceAllString(withoutCompilationDate(mof), "")
	}
	return clear(a) == clear(b)
}

// RunningVersion is the version of its configuration that a node runs, from its last report.
type RunningVersion struct {
	ConfigName string
	Checksum   string
	Commit     string // "" for a MOF sent by hand, or published before 2.0.1
	mof        []byte
}

// GetRunningVersion returns the version that a node runs. found is false when it is not
// known. Only the configuration that the rings follow counts, when a node has several.
func GetRunningVersion(database *sql.DB, agentID string) (v RunningVersion, found bool, err error) {
	v.ConfigName = strings.ToLower(agentConfigName(database, agentID))
	if _, err = QueryOptional(database.QueryRow(`SELECT COALESCE(applied_config_checksum, '') FROM agents WHERE agent_id = ?`, agentID), &v.Checksum); err != nil || v.Checksum == "" || v.ConfigName == "" {
		return v, false, err
	}
	found, err = QueryOptional(database.QueryRow(`SELECT mof_file, source_commit FROM (
			SELECT mof_file, COALESCE(source_commit, '') AS source_commit, ROW_NUMBER() OVER (ORDER BY id DESC) AS rn
			FROM configuration_model
			WHERE LOWER(COALESCE(original_name, name)) = ? AND UPPER(mof_sha256) = UPPER(?)
		) versions WHERE rn = 1`, v.ConfigName, v.Checksum), &v.mof, &v.Commit)
	return v, found, err
}

// TargetCommit returns the commit of the MOFs that a node must run, or "" when one of them
// has no known commit, or when they come from several commits.
func TargetCommit(database *sql.DB, configNames []string) (string, error) {
	commit := ""
	for _, name := range configNames {
		var c string
		if _, err := QueryOptional(database.QueryRow(`SELECT COALESCE(source_commit, '') FROM configuration_model WHERE LOWER(name) = LOWER(?)`, name), &c); err != nil {
			return "", fmt.Errorf("commit of configuration %s: %w", name, err)
		}
		if c == "" || (commit != "" && c != commit) {
			return "", nil
		}
		commit = c
	}
	return commit, nil
}

// AllowTargetAsRunning is for a node that is up to date. Its target was just compiled for
// its new certificate, and it is still the version that the node runs: the node may get
// it while its ring is closed. It returns false when the target is another version, and
// true with nothing to do when the MOF did not change.
func AllowTargetAsRunning(database *sql.DB, agentID string, running RunningVersion, thumbprint string) (bool, error) {
	var mof, previous []byte
	var checksum, commit, replaced string
	found, err := QueryOptional(database.QueryRow(`SELECT c.mof_file, COALESCE(c.mof_sha256, ''), COALESCE(c.source_commit, ''), p.mof_file, COALESCE(p.mof_sha256, '')
		FROM configuration_model c LEFT JOIN configuration_model p ON p.id = c.previous_id WHERE LOWER(c.name) = ?`, running.ConfigName), &mof, &checksum, &commit, &previous, &replaced)
	if err != nil || !found {
		return false, err
	}
	if strings.EqualFold(checksum, running.Checksum) {
		return true, nil // no credential
	}
	// Two commits can give the same content with another password: a node that was in the
	// trash during an import has a target older than the imported commit.
	if running.Commit == "" || commit != running.Commit {
		return false, nil
	}
	if !strings.EqualFold(replaced, running.Checksum) || !sameMOFButCredentials(previous, mof) {
		return false, nil
	}
	_, err = database.Exec(`UPDATE agents SET reencrypted_checksum = ?, reencrypted_from = ?, reencrypted_thumbprint = ? WHERE agent_id = ?`, checksum, running.Checksum, thumbprint, agentID)
	return true, err
}

// KeepReencryptedVersion stores the version that a node runs, compiled again from its
// commit for the new certificate of the node. It is an old version of the configuration:
// the target and the rings do not change. It refuses a MOF whose content is not the same.
func KeepReencryptedVersion(database *sql.DB, agentID string, running RunningVersion, compiled []service.CompiledConfiguration, thumbprint string) (int, error) {
	var mof []byte
	for _, c := range compiled {
		if strings.EqualFold(strings.TrimSpace(c.Name), running.ConfigName) {
			mof = c.Data
		}
	}
	switch {
	case len(mof) == 0:
		return 0, fmt.Errorf("the commit %s has no configuration %s", running.Commit, running.ConfigName)
	case sameCompiledMOF(running.mof, mof):
		return 0, nil // no credential
	case !sameMOFButCredentials(running.mof, mof):
		return 0, fmt.Errorf("the commit %s now gives another content than the version that the node runs (a tag changed?)", running.Commit)
	}
	tx, err := database.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	checksum := MofSHA256(mof)
	name := running.ConfigName + "-" + time.Now().UTC().Format("20060102_150405.000") + "-certificate"
	if _, err := tx.Exec(`INSERT INTO configuration_model (name, original_name, uploaded_by, mof_file, mof_sha256, source_commit) VALUES (?, ?, ?, ?, ?, ?)`, name, running.ConfigName, "certificate_renewal", mof, checksum, running.Commit); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`UPDATE agents SET reencrypted_checksum = ?, reencrypted_from = ?, reencrypted_thumbprint = ? WHERE agent_id = ?`, checksum, running.Checksum, thumbprint, agentID); err != nil {
		return 0, err
	}
	return 1, tx.Commit()
}

// ReencryptedMof returns the version that a node runs, encrypted for its new certificate,
// or nil. It is no longer valid when the certificate changed again, or when the node runs
// another version.
func (s *NodeStore) ReencryptedMof(agentID, configName string) (mof []byte, checksum string, err error) {
	_, err = QueryOptional(s.db.QueryRow(`SELECT mof_file, mof_sha256 FROM (
			SELECT c.mof_file, c.mof_sha256, ROW_NUMBER() OVER (ORDER BY c.id DESC) AS rn
			FROM agents a JOIN configuration_model c ON UPPER(c.mof_sha256) = UPPER(a.reencrypted_checksum)
			WHERE a.agent_id = ? AND LOWER(COALESCE(c.original_name, c.name)) = LOWER(?) AND a.deleted_at IS NULL
				AND LOWER(a.reencrypted_thumbprint) = LOWER(a.certificate_thumbprint)
				AND UPPER(a.applied_config_checksum) IN (UPPER(a.reencrypted_from), UPPER(a.reencrypted_checksum))
		) versions WHERE rn = 1`, agentID, configName), &mof, &checksum)
	if isMissingColumn(err) || isMissingTable(err) {
		return nil, "", nil // a schema before 2.0.2
	}
	return mof, checksum, err
}
