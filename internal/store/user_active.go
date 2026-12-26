package store

import (
	"database/sql"
)

// IsUserActiveByID reports whether the user with the given id exists and is
// active. It returns false for an unknown or deactivated account.
func IsUserActiveByID(db *sql.DB, userID int64) bool {
	if userID <= 0 {
		return false
	}
	var isActive bool
	if err := db.QueryRow("SELECT is_active FROM users WHERE id = ?", userID).Scan(&isActive); err != nil {
		return false
	}
	return isActive
}
