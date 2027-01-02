package store

import (
	"database/sql"
	"fmt"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
)

// PruneOldConfigurationVersions deletes the old versions of each configuration
// (original_name) beyond the configured cap: the current version is always kept, with
// the maxKeep-1 most recent old ones.
//
// An old version is recognised by its name (see IsOldVersionName): before 2.0.1, an
// update could give the current version a name that differs from original_name. A version
// that a node uses is never deleted, even beyond the cap.
//
// Returns the number of deleted versions.
func PruneOldConfigurationVersions(database *sql.DB, maxKeep int) (int64, error) {
	if maxKeep < 1 {
		return 0, fmt.Errorf("maxKeep must be >= 1")
	}
	tx, err := database.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	ids, err := oldVersionsBeyondTx(tx, maxKeep-1)
	if err != nil {
		return 0, err
	}
	var deleted, kept int64
	for _, id := range ids {
		used, err := configurationInUseTx(tx, id)
		if err != nil {
			return 0, err
		}
		if used {
			kept++
			continue
		}
		// The versions are chained by previous_id, a foreign key: it is cleared first.
		if _, err := tx.Exec(`UPDATE configuration_model SET previous_id = NULL WHERE previous_id = ?`, id); err != nil {
			return 0, err
		}
		if _, err := tx.Exec(`DELETE FROM configuration_model WHERE id = ?`, id); err != nil {
			return 0, err
		}
		deleted++
	}
	// Invalidate the rollout gate decisions (R10) atomically with the cleanup.
	if deleted > 0 {
		if _, err := bumpConfigRevisionTx(tx); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	if kept > 0 {
		logs.Infof("[CONFIG][CLEANUP] %d old version(s) kept beyond the limit: nodes use them", kept)
	}
	return deleted, nil
}

// oldVersionsBeyondTx returns the ids of the old versions beyond the keep most recent
// ones of each configuration.
func oldVersionsBeyondTx(tx *sql.Tx, keep int) ([]int64, error) {
	rows, err := tx.Query(`SELECT id, name, original_name FROM configuration_model WHERE original_name IS NOT NULL AND name <> original_name ORDER BY upload_date DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	seen := map[string]int{}
	for rows.Next() {
		var id int64
		var name, base string
		if err := rows.Scan(&id, &name, &base); err != nil {
			return nil, err
		}
		if !IsOldVersionName(name, base) {
			continue
		}
		base = strings.ToLower(base)
		if seen[base]++; seen[base] > keep {
			ids = append(ids, id)
		}
	}
	return ids, rows.Err()
}
