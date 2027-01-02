package store

import (
	"database/sql"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/utils"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
)

// ConfigurationListFilter selects the versions that ListConfigurationVersions returns.
type ConfigurationListFilter struct {
	CurrentOnly bool // only the current version of each configuration
	Limit       int  // 0 = no limit
	Offset      int
}

// ListConfigurationVersions returns the versions of the configurations without their
// MOF, which is not read: MofFile is nil. The newest comes first; with CurrentOnly, they
// are in the order of their name: a publication between two pages moves nothing, while it
// would give a new id to the configuration and hide another one.
func ListConfigurationVersions(db *sql.DB, f ConfigurationListFilter) ([]schema.ConfigurationModel, error) {
	query := `SELECT id, name, original_name, previous_id, uploaded_by, mof_sha256, upload_date, last_usage FROM configuration_model`
	if f.CurrentOnly {
		query += ` WHERE original_name = name ORDER BY name, id`
	} else {
		// Two versions can have the same date: the id keeps the pages stable.
		query += ` ORDER BY upload_date DESC, id DESC`
	}
	var args []interface{}
	switch {
	case IsMSSQL(currentDBDriver()) && f.Limit > 0:
		query += ` OFFSET ? ROWS FETCH NEXT ? ROWS ONLY`
		args = append(args, f.Offset, f.Limit)
	case IsMSSQL(currentDBDriver()) && f.Offset > 0:
		query += ` OFFSET ? ROWS`
		args = append(args, f.Offset)
	case f.Limit > 0:
		query += ` LIMIT ? OFFSET ?`
		args = append(args, f.Limit, f.Offset)
	case f.Offset > 0:
		query += ` LIMIT -1 OFFSET ?` // SQLite has no OFFSET without LIMIT
		args = append(args, f.Offset)
	}
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []schema.ConfigurationModel{}
	for rows.Next() {
		var cm schema.ConfigurationModel
		var uploadDate string
		var originalName, sha, lastUsage sql.NullString
		var previousID sql.NullInt64
		if err := rows.Scan(&cm.ID, &cm.Name, &originalName, &previousID, &cm.UploadedBy, &sha, &uploadDate, &lastUsage); err != nil {
			return nil, err
		}
		cm.MofSHA256 = sha.String
		cm.UploadDate = utils.ParseTimeFlexible(uploadDate)
		if originalName.Valid {
			cm.OriginalName = &originalName.String
		}
		if previousID.Valid {
			cm.PreviousID = &previousID.Int64
		}
		if lastUsage.String != "" {
			t := utils.ParseTimeFlexible(lastUsage.String)
			cm.LastUsage = &t
		}
		list = append(list, cm)
	}
	return list, rows.Err()
}

// ReadConfigurationContent reads the MOF of the version cm and the checksum stored with
// it. It returns sql.ErrNoRows when the version was deleted.
func ReadConfigurationContent(db *sql.DB, cm *schema.ConfigurationModel) error {
	var sha sql.NullString
	if err := db.QueryRow(`SELECT mof_file, mof_sha256 FROM configuration_model WHERE id = ?`, cm.ID).Scan(&cm.MofFile, &sha); err != nil {
		return err
	}
	cm.MofSHA256 = sha.String
	return nil
}
