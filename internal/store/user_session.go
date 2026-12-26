package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"log/slog"
	"time"
)

// SessionAccount is the account a console session belongs to, as it is now.
type SessionAccount struct {
	UserID int64
	Email  string
	Role   string
	Active bool
}

// CreateUserSession records a console session for an account and returns its id.
// expiresAt is the absolute end of the session. The rows past theirs are removed on
// the way.
func CreateUserSession(db *sql.DB, userID int64, expiresAt time.Time) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	id, driver := hex.EncodeToString(raw), currentDriver()
	if _, err := db.Exec(`DELETE FROM user_sessions WHERE expires_at < ?`, NowValue(driver)); err != nil {
		slog.Warn("remove expired console sessions", "error", err)
	}
	if _, err := db.Exec(`INSERT INTO user_sessions (id, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)`,
		id, userID, NowValue(driver), timeValue(driver, expiresAt)); err != nil {
		return "", fmt.Errorf("record console session: %w", err)
	}
	return id, nil
}

// GetSessionAccount returns the account of a console session, or sql.ErrNoRows when
// the session was ended.
func GetSessionAccount(db *sql.DB, sessionID string) (SessionAccount, error) {
	var a SessionAccount
	var role sql.NullString
	var active sql.NullBool
	err := db.QueryRow(`SELECT u.id, u.email, u.role, u.is_active
		FROM user_sessions s INNER JOIN users u ON u.id = s.user_id
		WHERE s.id = ?`, sessionID).Scan(&a.UserID, &a.Email, &role, &active)
	a.Role, a.Active = role.String, active.Bool
	return a, err
}

// EndUserSession ends one console session.
func EndUserSession(db *sql.DB, sessionID string) error {
	_, err := db.Exec(`DELETE FROM user_sessions WHERE id = ?`, sessionID)
	return err
}

// SetUserPassword stores a new password hash and ends the console sessions of the
// account, except keepSession (the one making the change; "" for none).
func SetUserPassword(db *sql.DB, userID, passwordHash, keepSession string) error {
	return inTx(db, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE users SET password_hash = ? WHERE id = ?`, passwordHash, userID); err != nil {
			return err
		}
		_, err := tx.Exec(`DELETE FROM user_sessions WHERE user_id = ? AND id <> ?`, userID, keepSession)
		return err
	})
}

// SetUserActive enables or disables an account. Disabling it ends its console
// sessions, so that enabling it again does not bring them back.
func SetUserActive(db *sql.DB, userID string, active bool) error {
	return inTx(db, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE users SET is_active = ? WHERE id = ?`, active, userID); err != nil || active {
			return err
		}
		_, err := tx.Exec(`DELETE FROM user_sessions WHERE user_id = ?`, userID)
		return err
	})
}

// DeleteUser removes an account with its console sessions and its API tokens.
func DeleteUser(db *sql.DB, userID string) error {
	return inTx(db, func(tx *sql.Tx) error {
		for _, q := range []string{
			`DELETE FROM user_sessions WHERE user_id = ?`,
			`DELETE FROM user_api_tokens WHERE user_id = ?`,
			`DELETE FROM users WHERE id = ?`,
		} {
			if _, err := tx.Exec(q, userID); err != nil {
				return err
			}
		}
		return nil
	})
}

func inTx(db *sql.DB, do func(tx *sql.Tx) error) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := do(tx); err != nil {
		return err
	}
	return tx.Commit()
}
