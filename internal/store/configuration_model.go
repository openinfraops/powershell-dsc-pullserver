package store

import (
	"bytes"
	"database/sql"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/utils"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
)

// ConfigurationModel represents a MOF configuration model.
// property: name of the property.
// value: value of the property.
// mofFile: content of the MOF file (BLOB).
// uploadDate: upload date.
//
// The current version, if any, becomes an old one in the same transaction: a failure leaves it
// in place, and uploads at the same moment leave one current version. It returns false, and
// changes nothing, when the MOF is the one of the current version.
func CreateConfigurationModel(db *sql.DB, cm *schema.ConfigurationModel) (bool, error) {
	tx, err := db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	// Bump the global configuration revision so the rollout gate pull path can
	// detect (at O(1) cost) that a persisted gate decision predates this publish
	// (R10). It commits atomically with the insert. It comes first: two uploads of
	// the same configuration then run one after the other.
	if _, err := bumpConfigRevisionTx(tx); err != nil {
		return false, err
	}
	var currentID int64
	var currentMof []byte
	first := firstRow(`id, mof_file FROM configuration_model WHERE name = ? ORDER BY upload_date DESC, id DESC`)
	found, err := QueryOptional(tx.QueryRow(first, cm.Name), &currentID, &currentMof)
	if err != nil {
		return false, err
	}
	var previousID interface{}
	if found {
		if bytes.Equal(currentMof, cm.MofFile) {
			return false, nil
		}
		// By name and not by id: before 2.0.3, uploads at the same moment could leave several
		// current versions.
		versionName := cm.Name + "-" + time.Now().UTC().Format("20060102_150405.000")
		if _, err := tx.Exec(`UPDATE configuration_model SET name = ? WHERE name = ?`, versionName, cm.Name); err != nil {
			return false, err
		}
		previousID = currentID
	}
	if _, err := tx.Exec(`INSERT INTO configuration_model (name, uploaded_by, mof_file, mof_sha256, original_name, previous_id) VALUES (?, ?, ?, ?, ?, ?)`, cm.Name, cm.UploadedBy, cm.MofFile, MofSHA256(cm.MofFile), cm.OriginalName, previousID); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// firstRow returns a SELECT that gives one row, for the configured driver.
func firstRow(query string) string {
	if IsMSSQL(currentDBDriver()) {
		return "SELECT TOP 1 " + query
	}
	return "SELECT " + query + " LIMIT 1"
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

// Refusals of UpdateConfigurationModel. Nothing is changed.
var (
	ErrConfigurationNotFound   = errors.New("configuration not found")
	ErrConfigurationNotCurrent = errors.New("this is an old version of the configuration")
	ErrConfigurationNameTaken  = errors.New("another configuration has this name")
)

// ConfigurationUpdate is the result of UpdateConfigurationModel.
type ConfigurationUpdate struct {
	Name       string // name of the configuration after the update
	ArchivedID int64  // version that keeps the previous MOF, 0 when the MOF is the same
	Changed    bool
}

// UpdateConfigurationModel publishes a new MOF for the current version cm.ID.
//
// The row keeps its id, because the clients of the API reuse it: the previous MOF
// is copied to a new row, which becomes the old version. An empty name keeps the
// current one. Everything commits together.
func UpdateConfigurationModel(db *sql.DB, cm *schema.ConfigurationModel) (ConfigurationUpdate, error) {
	var none ConfigurationUpdate
	tx, err := db.Begin()
	if err != nil {
		return none, err
	}
	defer tx.Rollback()
	// Bump the global configuration revision so the rollout gate pull path can
	// detect (at O(1) cost) that a persisted gate decision predates this publish
	// (R10). It commits atomically with the update. It comes first: two updates of
	// the same configuration then run one after the other.
	if _, err := bumpConfigRevisionTx(tx); err != nil {
		return none, err
	}
	var oldName string
	var originalName sql.NullString
	var oldMof []byte
	err = tx.QueryRow(`SELECT name, original_name, mof_file FROM configuration_model WHERE id = ?`, cm.ID).Scan(&oldName, &originalName, &oldMof)
	if errors.Is(err, sql.ErrNoRows) {
		return none, ErrConfigurationNotFound
	}
	if err != nil {
		return none, err
	}
	if IsOldVersionName(oldName, originalName.String) {
		return none, ErrConfigurationNotCurrent
	}

	res := ConfigurationUpdate{Name: strings.ToLower(strings.TrimSpace(cm.Name))}
	if res.Name == "" && oldName == "" {
		// Before 2.0.1, an update without a name emptied the name.
		res.Name = originalName.String
	}
	renamed := res.Name != "" && !strings.EqualFold(res.Name, oldName)
	if !renamed {
		res.Name = oldName
	}
	sameMof := bytes.Equal(oldMof, cm.MofFile)
	if sameMof && !renamed {
		return res, nil
	}
	if renamed {
		if err := renameConfigurationHistoryTx(tx, cm.ID, oldName, res.Name); err != nil {
			return none, err
		}
	}
	if !sameMof {
		if res.ArchivedID, err = archiveConfigurationTx(tx, cm.ID, res.Name); err != nil {
			return none, err
		}
		if _, err := tx.Exec(`UPDATE configuration_model SET previous_id = ?, uploaded_by = ?, upload_date = ?, mof_file = ?, mof_sha256 = ?, source_commit = NULL, last_usage = NULL WHERE id = ?`,
			res.ArchivedID, cm.UploadedBy, NowValue(currentDBDriver()), cm.MofFile, MofSHA256(cm.MofFile), cm.ID); err != nil {
			return none, err
		}
	}
	if _, err := tx.Exec(`UPDATE configuration_model SET name = ?, original_name = ? WHERE id = ?`, res.Name, res.Name, cm.ID); err != nil {
		return none, err
	}
	if err := refreshConfigTargetsTx(tx, oldName, res.Name); err != nil {
		return none, err
	}
	if err := tx.Commit(); err != nil {
		return none, err
	}
	res.Changed = true
	return res, nil
}

// oldVersionSuffix is the date that the publications add to the name of an old version:
// "-20260102_150405.000", or "-20260102T150405Z" after an upload.
var oldVersionSuffix = regexp.MustCompile(`^-[0-9]{8}[_T][0-9]{6}`)

// IsOldVersionName tells whether name is an old version of the configuration base. A
// name that only differs from base is not one: before 2.0.1, an update changed the
// name of the current version and left original_name as it was.
func IsOldVersionName(name, base string) bool {
	return base != "" && len(name) > len(base) && strings.EqualFold(name[:len(base)], base) &&
		oldVersionSuffix.MatchString(name[len(base):])
}

// renameConfigurationHistoryTx attaches the old versions of a configuration to its
// new name. It refuses a name that another row already has.
func renameConfigurationHistoryTx(tx *sql.Tx, id int64, oldName, newName string) error {
	var taken int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM configuration_model WHERE LOWER(name) = ? AND id <> ?`, newName, id).Scan(&taken); err != nil {
		return err
	}
	if taken > 0 {
		return ErrConfigurationNameTaken
	}
	_, err := tx.Exec(`UPDATE configuration_model SET original_name = ? WHERE original_name = ? AND id <> ?`, newName, oldName, id)
	return err
}

// archiveConfigurationTx copies the row id, with its author and its dates, to an old
// version of the configuration base. It returns the id of the copy.
func archiveConfigurationTx(tx *sql.Tx, id int64, base string) (int64, error) {
	versionName := base + "-" + time.Now().UTC().Format("20060102_150405.000")
	if _, err := tx.Exec(`INSERT INTO configuration_model (name, original_name, previous_id, upload_date, uploaded_by, mof_file, mof_sha256, source_commit, last_usage)
		SELECT ?, ?, previous_id, upload_date, uploaded_by, mof_file, mof_sha256, source_commit, last_usage FROM configuration_model WHERE id = ?`, versionName, base, id); err != nil {
		return 0, err
	}
	var archivedID int64
	err := tx.QueryRow(`SELECT MAX(id) FROM configuration_model WHERE name = ?`, versionName).Scan(&archivedID)
	return archivedID, err
}

// DeleteConfigurationModel deletes one version of a configuration. It returns
// ErrConfigurationInUse, and deletes nothing, when a node uses it.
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
	if used, err := configurationInUseTx(tx, id); err != nil {
		return err
	} else if used {
		return ErrConfigurationInUse
	}
	// Another version can point to this one: the foreign key would refuse the delete.
	if _, err := tx.Exec(`UPDATE configuration_model SET previous_id = NULL WHERE previous_id = ?`, id); err != nil {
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
