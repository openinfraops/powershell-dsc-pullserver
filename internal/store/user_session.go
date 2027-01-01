package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
)

// SessionAccount is the account a console session belongs to, as it is now.
type SessionAccount struct {
	UserID int64
	Email  string
	Role   string
	Active bool
}

// ErrAccountChanged means that no session was opened because the account was
// disabled, deleted or given another password while the login was being checked.
var ErrAccountChanged = errors.New("account changed during the login")

// lockAccount changes nothing, but takes the write lock of the account's row. Every
// transaction that opens or ends the sessions of an account starts with a write on
// that row, so that a login and a password change follow one another.
const lockAccount = `UPDATE users SET is_active = is_active WHERE id = ?`

// CreateUserSession records a console session for an active account and returns its
// id. passwordHash is the hash the password was checked against ("" for a SAML
// login): the session is refused with ErrAccountChanged if it is no longer the
// account's. expiresAt is the absolute end of the session. The rows past theirs are
// removed on the way.
func CreateUserSession(db *sql.DB, userID int64, passwordHash string, expiresAt time.Time) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	id, driver := hex.EncodeToString(raw), currentDriver()
	if _, err := db.Exec(`DELETE FROM user_sessions WHERE expires_at < ?`, NowValue(driver)); err != nil {
		slog.Warn("remove expired console sessions", "error", err)
	}
	err := inTx(db, func(tx *sql.Tx) error {
		if _, err := tx.Exec(lockAccount, userID); err != nil {
			return err
		}
		var hash string
		var active sql.NullBool
		err := tx.QueryRow(`SELECT password_hash, is_active FROM users WHERE id = ?`, userID).Scan(&hash, &active)
		if errors.Is(err, sql.ErrNoRows) || err == nil && (!active.Bool || passwordHash != "" && hash != passwordHash) {
			return ErrAccountChanged
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(`INSERT INTO user_sessions (id, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)`,
			id, userID, NowValue(driver), timeValue(driver, expiresAt))
		return err
	})
	if err != nil {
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

// ChangeOwnPassword is SetUserPassword for a user who gave the current password, whose hash
// is oldHash. It changes nothing and returns ErrAccountChanged when the account has another
// password since, or is not active any more.
func ChangeOwnPassword(db *sql.DB, userID int64, oldHash, newHash, keepSession string) error {
	return inTx(db, func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE users SET password_hash = ? WHERE id = ? AND password_hash = ? AND is_active = 1`, newHash, userID, oldHash)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n != 1 {
			return ErrAccountChanged
		}
		_, err = tx.Exec(`DELETE FROM user_sessions WHERE user_id = ? AND id <> ?`, userID, keepSession)
		return err
	})
}

// ErrLastAdmin refuses a change that would leave the console without any active
// administrator: nobody could sign in to repair it.
var ErrLastAdmin = errors.New("this is the last active administrator: give the role to another active account first")

// keepingAnAdmin runs a change of an account in a transaction, and cancels it with
// ErrLastAdmin when it removes the last active administrator. The administrators are
// locked first, so two of them cannot remove each other at the same time.
func keepingAnAdmin(db *sql.DB, do func(tx *sql.Tx) error) error {
	return inTx(db, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE users SET is_active = is_active WHERE role = 'admin'`); err != nil {
			return err
		}
		before, err := hasActiveAdmin(tx)
		if err != nil {
			return err
		}
		if err := do(tx); err != nil {
			return err
		}
		after, err := hasActiveAdmin(tx)
		if err != nil {
			return err
		}
		if before && !after {
			return ErrLastAdmin
		}
		return nil
	})
}

// hasActiveAdmin compares the role in Go, as auth.IsAdmin does: SQL Server usually
// ignores the case, and "Admin" gives no right.
func hasActiveAdmin(tx *sql.Tx) (bool, error) {
	rows, err := tx.Query(`SELECT role FROM users WHERE is_active = 1 AND role = 'admin'`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		var role string
		if err := rows.Scan(&role); err != nil {
			return false, err
		}
		found = found || role == "admin"
	}
	return found, rows.Err()
}

// UpdateUser stores the profile, the role and the status of an account. An account
// that is not active keeps no console session.
func UpdateUser(db *sql.DB, userID string, u schema.User) error {
	return keepingAnAdmin(db, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE users SET first_name=?, last_name=?, email=?, role=?, is_active=?, last_logon_date=? WHERE id=?`,
			u.FirstName, u.LastName, u.Email, u.Role, u.IsActive, u.LastLogonDate, userID); err != nil || u.IsActive {
			return err
		}
		_, err := tx.Exec(`DELETE FROM user_sessions WHERE user_id = ?`, userID)
		return err
	})
}

// SetUserActive enables or disables an account. Disabling it ends its console
// sessions, so that enabling it again does not bring them back.
func SetUserActive(db *sql.DB, userID string, active bool) error {
	return keepingAnAdmin(db, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE users SET is_active = ? WHERE id = ?`, active, userID); err != nil || active {
			return err
		}
		_, err := tx.Exec(`DELETE FROM user_sessions WHERE user_id = ?`, userID)
		return err
	})
}

// DeleteUser removes an account with its console sessions and its API tokens.
func DeleteUser(db *sql.DB, userID string) error {
	return keepingAnAdmin(db, func(tx *sql.Tx) error {
		for _, q := range []string{
			lockAccount,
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
