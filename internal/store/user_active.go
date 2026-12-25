package store

import (
	"database/sql"
)

// IsUserActive reports whether a user with the given email exists and is active
// (is_active = 1). It returns false for an unknown or deactivated account.
//
// This is the single gate used by every authentication / authorization boundary
// so that disabling a user (SetUserActive) revokes access granted by an already
// issued JWT or a still-valid API token (GHSA-5x62).
func IsUserActive(db *sql.DB, email string) bool {
	if email == "" {
		return false
	}
	var isActive bool
	if err := db.QueryRow("SELECT is_active FROM users WHERE email = ?", email).Scan(&isActive); err != nil {
		return false
	}
	return isActive
}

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
