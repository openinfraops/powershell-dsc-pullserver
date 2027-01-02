package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
)

// MofSHA256 returns the uppercase hex SHA-256 of a MOF blob, the single format
// used for gate checksums and the mof_sha256 column (item 8). No other code may
// compute a configuration checksum for gating; this is the one helper.
func MofSHA256(mof []byte) string {
	sum := sha256.Sum256(mof)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// BackfillMofSHA256 fills configuration_model.mof_sha256 for every row whose
// value is NULL or ”. It runs right after Migrate (see the 0003 migration
// header) and is idempotent: a second run finds no row to update and takes
// milliseconds. A row that fails to hash is logged at error and skipped — it
// never blocks startup (currentChecksumForConfig lazily repairs it on first
// read as a fallback).
func BackfillMofSHA256(database *sql.DB) error {
	start := time.Now()
	rows, err := database.Query(`SELECT id FROM configuration_model WHERE mof_sha256 IS NULL OR mof_sha256 = ''`)
	if err != nil {
		return err
	}
	var todo []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		todo = append(todo, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}

	// One blob at a time: the MOFs are never all held in memory.
	updated := 0
	for _, id := range todo {
		var mof []byte
		if err := database.QueryRow(`SELECT mof_file FROM configuration_model WHERE id = ?`, id).Scan(&mof); err != nil {
			logs.Errorf("backfill mof_sha256: read configuration %d: %v", id, err)
			continue
		}
		if _, err := database.Exec(`UPDATE configuration_model SET mof_sha256 = ? WHERE id = ? AND (mof_sha256 IS NULL OR mof_sha256 = '')`, MofSHA256(mof), id); err != nil {
			logs.Errorf("backfill mof_sha256 for configuration %d: %v", id, err)
			continue
		}
		updated++
	}
	if updated > 0 {
		logs.Infof("backfilled mof_sha256 for %d configuration(s) in %s", updated, time.Since(start).Round(time.Millisecond))
	}
	return nil
}
