package store

import "database/sql"

// RolloutConsoleOnly tells whether only a console session may release a ring
// (dsc_settings.rollout_console_only, off by default). An error must not be taken for
// "off".
func RolloutConsoleOnly(database *sql.DB) (bool, error) {
	var on bool
	err := database.QueryRow(`SELECT rollout_console_only FROM dsc_settings WHERE id = 1`).Scan(&on)
	if err == sql.ErrNoRows || (err != nil && (isMissingTable(err) || isMissingColumn(err))) {
		return false, nil
	}
	return on, err
}

// SetRolloutConsoleOnly writes the setting read by RolloutConsoleOnly.
func SetRolloutConsoleOnly(database *sql.DB, on bool) error {
	_, err := database.Exec(`UPDATE dsc_settings SET rollout_console_only = ? WHERE id = 1`, on)
	if err != nil && !on && isMissingColumn(err) {
		return nil
	}
	return err
}
