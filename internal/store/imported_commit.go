package store

import (
	"database/sql"
	"errors"
)

// ImportedCommitMarker stores the last commit fully imported from the
// configuration repository (configuration_repo_settings.last_imported_commit).
// It implements service.ImportedCommitStore.
type ImportedCommitMarker struct {
	DB *sql.DB
}

// Get returns the recorded commit. known is false when the column is NULL.
func (m ImportedCommitMarker) Get() (commit string, known bool, err error) {
	var v sql.NullString
	if err := m.DB.QueryRow(`SELECT last_imported_commit FROM configuration_repo_settings WHERE id = 1`).Scan(&v); err != nil {
		return "", false, err
	}
	return v.String, v.Valid, nil
}

// Set records the commit. It fails when the settings row is missing, because the
// commit would silently not be recorded.
func (m ImportedCommitMarker) Set(commit string) error {
	res, err := m.DB.Exec(`UPDATE configuration_repo_settings SET last_imported_commit = ? WHERE id = 1`, commit)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return errors.New("configuration_repo_settings row is missing")
	}
	return nil
}
