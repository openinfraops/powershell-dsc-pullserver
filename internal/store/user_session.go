package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
)

// SessionAccount is the account a console session belongs to, as it is now.
type SessionAccount struct {
	UserID int64
	Email  string
	Role   string
	Active bool
	// MustChangePassword limits the session to the change of the password: an administrator
	// chose it, or it is too old. Never set for a SAML account.
	MustChangePassword bool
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
	var source, changedAt sql.NullString
	var mustChange sql.NullBool
	var maxAgeDays int
	err := db.QueryRow(`SELECT u.id, u.email, u.role, u.is_active, u.source, u.must_change_password, u.password_changed_at,
			COALESCE((SELECT password_max_age_days FROM authentication_settings WHERE id = 1), 0)
		FROM user_sessions s INNER JOIN users u ON u.id = s.user_id
		WHERE s.id = ?`, sessionID).Scan(&a.UserID, &a.Email, &role, &active, &source, &mustChange, &changedAt, &maxAgeDays)
	a.Role, a.Active = role.String, active.Bool
	if !strings.EqualFold(source.String, "saml") {
		a.MustChangePassword = mustChange.Bool || passwordTooOld(changedAt.String, maxAgeDays)
	}
	return a, err
}

// passwordTooOld compares in Go: the dates of the two engines do not compare the same way. A
// password without a date has not been dated by the migration nor by a change: with a
// maximum age, it is taken as too old. The user only has to choose another one.
func passwordTooOld(changedAt string, maxAgeDays int) bool {
	if maxAgeDays <= 0 {
		return false
	}
	t, ok := parseDBTimeString(changedAt)
	return !ok || time.Since(t) > time.Duration(maxAgeDays)*24*time.Hour
}

// EndUserSession ends one console session.
func EndUserSession(db *sql.DB, sessionID string) error {
	_, err := db.Exec(`DELETE FROM user_sessions WHERE id = ?`, sessionID)
	return err
}

// PasswordChange is a new password for a local account.
type PasswordChange struct {
	UserID  int64
	NewHash string
	// OldHash is the hash that the current password was checked against, for a user who changes
	// their own password. The change is refused with ErrAccountChanged if it is no longer the
	// one of the account, or if the account is not active any more. Empty for an administrator.
	OldHash string
	// KeepSession is the session that makes the change. The other ones of the account end.
	KeepSession string
	// MustChange asks the user for another password at the next sign-in.
	MustChange bool
}

// lockedPasswordHistory reads how many previous hashes to keep. Until the end of the
// transaction, SaveAuthenticationSettings waits. On SQLite, the transaction already has the only
// write lock. On SQL Server, the lock is a shared one: each request of the console reads this row
// with the one of its account (GetSessionAccount), and a write lock could deadlock with it.
func lockedPasswordHistory(tx *sql.Tx) (history int, err error) {
	hint := ""
	if IsMSSQL(currentDriver()) {
		hint = " WITH (HOLDLOCK)"
	}
	err = tx.QueryRow(`SELECT password_history FROM authentication_settings` + hint + ` WHERE id = 1`).Scan(&history)
	return history, err
}

// ChangePassword stores a new password. It reads here how many previous hashes to keep: an
// administrator can turn the rule off while the password is checked.
func ChangePassword(db *sql.DB, c PasswordChange) error {
	return inTx(db, func(tx *sql.Tx) error {
		history, err := lockedPasswordHistory(tx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(lockAccount, c.UserID); err != nil {
			return err
		}
		var old string
		var active sql.NullBool
		err = tx.QueryRow(`SELECT password_hash, is_active FROM users WHERE id = ?`, c.UserID).Scan(&old, &active)
		if errors.Is(err, sql.ErrNoRows) || err == nil && c.OldHash != "" && (old != c.OldHash || !active.Bool) {
			return ErrAccountChanged
		}
		if err != nil {
			return err
		}
		now := NowValue(currentDriver())
		if _, err := tx.Exec(`UPDATE users SET password_hash = ?, password_changed_at = ?, must_change_password = ? WHERE id = ?`, c.NewHash, now, c.MustChange, c.UserID); err != nil {
			return err
		}
		if history > 0 && old != "" {
			if _, err := tx.Exec(`INSERT INTO password_history (user_id, password_hash, replaced_at) VALUES (?, ?, ?)`, c.UserID, old, now); err != nil {
				return err
			}
		}
		if err := trimPasswordHistory(tx, c.UserID, history); err != nil {
			return err
		}
		_, err = tx.Exec(`DELETE FROM user_sessions WHERE user_id = ? AND id <> ?`, c.UserID, c.KeepSession)
		return err
	})
}

// trimPasswordHistory keeps the most recent hashes only: an old one serves no purpose.
func trimPasswordHistory(tx *sql.Tx, userID int64, keep int) error {
	hashes, err := passwordHistory(tx, userID)
	if err != nil {
		return err
	}
	for i := keep; i < len(hashes); i++ {
		if _, err := tx.Exec(`DELETE FROM password_history WHERE id = ?`, hashes[i].id); err != nil {
			return err
		}
	}
	return nil
}

type previousPassword struct {
	id   int64
	hash string
}

// passwordHistory returns the previous hashes of an account, the most recent first.
func passwordHistory(q interface {
	Query(string, ...any) (*sql.Rows, error)
}, userID int64) ([]previousPassword, error) {
	rows, err := q.Query(`SELECT id, password_hash FROM password_history WHERE user_id = ? ORDER BY id DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var hashes []previousPassword
	for rows.Next() {
		var p previousPassword
		if err := rows.Scan(&p.id, &p.hash); err != nil {
			return nil, err
		}
		hashes = append(hashes, p)
	}
	return hashes, rows.Err()
}

// PreviousPasswordHashes returns at most limit previous hashes, the most recent first.
func PreviousPasswordHashes(db *sql.DB, userID int64, limit int) ([]string, error) {
	if limit <= 0 {
		return nil, nil
	}
	previous, err := passwordHistory(db, userID)
	if err != nil {
		return nil, err
	}
	var hashes []string
	for i := 0; i < len(previous) && i < limit; i++ {
		hashes = append(hashes, previous[i].hash)
	}
	return hashes, nil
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
			`DELETE FROM password_history WHERE user_id = ?`,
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
