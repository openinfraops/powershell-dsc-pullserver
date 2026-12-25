package store

import (
	"database/sql"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/platform/utils"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
)

// ConfigurationModel represents a MOF configuration model.
// property: name of the property.
// value: value of the property.
// mofFile: content of the MOF file (BLOB).
// uploadDate: upload date.
func CreateConfigurationModel(db *sql.DB, cm *schema.ConfigurationModel) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Bump the global configuration revision so the rollout gate pull path can
	// detect (at O(1) cost) that a persisted gate decision predates this publish
	// (R10). It commits atomically with the insert.
	if _, err := bumpConfigRevisionTx(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO configuration_model (name, uploaded_by, mof_file, mof_sha256, original_name) VALUES (?, ?, ?, ?, ?)`, cm.Name, cm.UploadedBy, cm.MofFile, MofSHA256(cm.MofFile), cm.OriginalName); err != nil {
		return err
	}
	return tx.Commit()
}

func GetConfigurationModel(db *sql.DB, id int64) (*schema.ConfigurationModel, error) {
	row := db.QueryRow(`SELECT id, name, original_name, previous_id, uploaded_by, mof_file, mof_sha256, upload_date, last_usage FROM configuration_model WHERE id = ?`, id)
	var cm schema.ConfigurationModel
	var uploadDate string
	var lastUsage sql.NullString
	var originalName sql.NullString
	var previousID sql.NullInt64
	var mofSHA256 sql.NullString
	if err := row.Scan(&cm.ID, &cm.Name, &originalName, &previousID, &cm.UploadedBy, &cm.MofFile, &mofSHA256, &uploadDate, &lastUsage); err != nil {
		return nil, err
	}
	if mofSHA256.Valid {
		cm.MofSHA256 = mofSHA256.String
	}
	if originalName.Valid {
		cm.OriginalName = &originalName.String
	} else {
		cm.OriginalName = nil
	}
	if previousID.Valid {
		cm.PreviousID = &previousID.Int64
	} else {
		cm.PreviousID = nil
	}
	t := utils.ParseTimeFlexible(uploadDate)
	cm.UploadDate = t
	if lastUsage.Valid && lastUsage.String != "" {
		t2 := utils.ParseTimeFlexible(lastUsage.String)
		cm.LastUsage = &t2
	} else {
		cm.LastUsage = nil
	}
	return &cm, nil
}

func ListConfigurationModels(db *sql.DB) ([]schema.ConfigurationModel, error) {
	rows, err := db.Query(`SELECT id, name, original_name, previous_id, uploaded_by, mof_file, mof_sha256, upload_date, last_usage FROM configuration_model ORDER BY upload_date DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []schema.ConfigurationModel
	for rows.Next() {
		var cm schema.ConfigurationModel
		var uploadDate string
		var lastUsage sql.NullString
		var originalName sql.NullString
		var previousID sql.NullInt64
		var mofSHA256 sql.NullString
		if err := rows.Scan(&cm.ID, &cm.Name, &originalName, &previousID, &cm.UploadedBy, &cm.MofFile, &mofSHA256, &uploadDate, &lastUsage); err != nil {
			return nil, err
		}
		if mofSHA256.Valid {
			cm.MofSHA256 = mofSHA256.String
		}
		if originalName.Valid {
			cm.OriginalName = &originalName.String
		} else {
			cm.OriginalName = nil
		}
		if previousID.Valid {
			cm.PreviousID = &previousID.Int64
		} else {
			cm.PreviousID = nil
		}
		t := utils.ParseTimeFlexible(uploadDate)
		cm.UploadDate = t
		if lastUsage.Valid && lastUsage.String != "" {
			t2 := utils.ParseTimeFlexible(lastUsage.String)
			cm.LastUsage = &t2
		} else {
			cm.LastUsage = nil
		}
		list = append(list, cm)
	}
	return list, nil
}

func UpdateConfigurationModel(db *sql.DB, cm *schema.ConfigurationModel) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Bump the global configuration revision so the rollout gate pull path can
	// detect (at O(1) cost) that a persisted gate decision predates this publish
	// (R10). It commits atomically with the update.
	if _, err := bumpConfigRevisionTx(tx); err != nil {
		return err
	}
	var oldName string
	if err := tx.QueryRow(`SELECT name FROM configuration_model WHERE id = ?`, cm.ID).Scan(&oldName); err != nil && err != sql.ErrNoRows {
		return err
	}
	if _, err := tx.Exec(`UPDATE configuration_model SET name = ?, uploaded_by = ?, mof_file = ?, mof_sha256 = ? WHERE id = ?`, cm.Name, cm.UploadedBy, cm.MofFile, MofSHA256(cm.MofFile), cm.ID); err != nil {
		return err
	}
	if err := refreshConfigTargetsTx(tx, oldName, cm.Name); err != nil {
		return err
	}
	return tx.Commit()
}

func DeleteConfigurationModel(db *sql.DB, id int64) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Deleting a configuration changes the effective config for any node bound to
	// it (currentChecksumForConfig then yields ""), so it must invalidate the
	// rollout gate decisions (R10). The bump is atomic with the delete.
	if _, err := bumpConfigRevisionTx(tx); err != nil {
		return err
	}
	var name string
	if err := tx.QueryRow(`SELECT name FROM configuration_model WHERE id = ?`, id).Scan(&name); err != nil && err != sql.ErrNoRows {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM configuration_model WHERE id = ?`, id); err != nil {
		return err
	}
	if err := refreshConfigTargetsTx(tx, name); err != nil {
		return err
	}
	return tx.Commit()
}
