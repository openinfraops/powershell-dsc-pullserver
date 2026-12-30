package store

import (
	"database/sql"
	"errors"
)

// ErrConfigurationInUse is returned when a node uses the version to delete.
var ErrConfigurationInUse = errors.New("a node uses this version of the configuration")

// configurationInUseTx reports whether a node uses this version of a configuration:
//   - it is linked to its name;
//   - it has no link, and the version has its name (the fallback of GetDscAction);
//   - it runs the version, from its last report. In maintenance, it can ask for it again.
//     When several versions have the same MOF, only one has to stay: the current one, or
//     the latest (the one that MaintenanceVersion gives);
//   - it is the version that the node runs, encrypted for its new certificate (#118).
//
// An error means that the version must not be deleted.
func configurationInUseTx(tx *sql.Tx, id int64) (bool, error) {
	var used int
	err := tx.QueryRow(`SELECT COUNT(*) FROM configuration_model c WHERE c.id = ? AND (
		EXISTS (SELECT 1 FROM agent_configurations ac WHERE LOWER(ac.configuration_name) = LOWER(c.name))
		OR EXISTS (SELECT 1 FROM agents a WHERE a.deleted_at IS NULL AND LOWER(a.node_name) = LOWER(c.name)
			AND NOT EXISTS (SELECT 1 FROM agent_configurations ac WHERE ac.agent_id = a.agent_id))
		OR (COALESCE(c.mof_sha256, '') <> ''
			AND EXISTS (SELECT 1 FROM agents a WHERE a.deleted_at IS NULL AND (UPPER(a.applied_config_checksum) = UPPER(c.mof_sha256)
				OR (UPPER(a.reencrypted_checksum) = UPPER(c.mof_sha256) AND UPPER(a.reencrypted_from) = UPPER(a.applied_config_checksum))))
			AND NOT EXISTS (SELECT 1 FROM configuration_model o WHERE o.id <> c.id AND UPPER(o.mof_sha256) = UPPER(c.mof_sha256)
				AND LOWER(COALESCE(o.original_name, o.name)) = LOWER(COALESCE(c.original_name, c.name))
				AND (o.name = o.original_name OR (o.id > c.id AND c.name <> COALESCE(c.original_name, c.name))))))`, id).Scan(&used)
	return used > 0, err
}
