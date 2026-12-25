package store

import (
	"database/sql"
	"fmt"
)

// PruneOldConfigurationVersions deletes the historical versions of each
// configuration (original_name) beyond the configured cap.
//
// Versioning model:
//   - the active version has name == original_name (base);
//   - prior versions have original_name == base but a versioned name
//     (base-<timestamp>).
//
// The active version (name == original_name) is always kept and, for each base,
// the maxKeep-1 most recent historical versions. Older historical versions are
// deleted.
//
// Returns the number of deleted versions.
func PruneOldConfigurationVersions(database *sql.DB, maxKeep int) (int64, error) {
	if maxKeep < 1 {
		return 0, fmt.Errorf("maxKeep must be >= 1")
	}

	// ROW_NUMBER() OVER (PARTITION BY original_name ...) is supported by both
	// SQLite (>= 3.25) and MSSQL: the same query serves both drivers.
	// historyLimit = maxKeep - 1: number of historical versions kept per base.
	historyLimit := maxKeep - 1

	// Select the rows to delete (the oldest historical versions).
	// The sub-query is shared between the unlinking UPDATE and the DELETE so that
	// the two stay in sync.
	toDelete := `SELECT id FROM (
	       SELECT id,
	              ROW_NUMBER() OVER (PARTITION BY original_name ORDER BY upload_date DESC, id DESC) AS rn
	       FROM configuration_model
	       WHERE original_name IS NOT NULL AND original_name <> ''
	         AND name <> original_name
	   ) t
	   WHERE t.rn > ?`

	// Versions are chained via configuration_model.previous_id (a self-referencing
	// foreign key on MSSQL: FK__configura__previ__...). Deleting a version that is
	// still referenced by another row (a newer one, or a row from the same batch)
	// violates the NO ACTION constraint. So the chain is broken BEFORE the DELETE:
	// previous_id is set to NULL on every row pointing to a row to be deleted
	// (including within the deleted batch), then the delete runs.
	tx, err := database.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(
		`UPDATE configuration_model SET previous_id = NULL WHERE previous_id IN (`+toDelete+`)`, historyLimit); err != nil {
		return 0, err
	}

	result, err := tx.Exec(
		`DELETE FROM configuration_model
		 WHERE original_name IS NOT NULL AND original_name <> ''
		   AND name <> original_name
		   AND id IN (`+toDelete+`)`, historyLimit)
	if err != nil {
		return 0, err
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return 0, err
	}
	// Deleting a historical version can change the effective config for any node
	// bound to a versioned name, so invalidate the rollout gate decisions (R10)
	// atomically with the cleanup.
	if rows > 0 {
		if _, err := bumpConfigRevisionTx(tx); err != nil {
			return 0, err
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, err
	}

	return rows, nil
}
