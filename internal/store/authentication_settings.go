package store

import (
	"database/sql"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"
)

// LoginLimits are the limits on the failed sign-ins (#74).
type LoginLimits struct {
	MaxAttempts           int `json:"login_max_attempts"`             // one address on one account
	MaxAttemptsPerAddress int `json:"login_max_attempts_per_address"` // one address on all accounts
	WindowMinutes         int `json:"login_window_minutes"`
}

// Window is the time during which a failure counts, and so how long a block can last.
func (l LoginLimits) Window() time.Duration { return time.Duration(l.WindowMinutes) * time.Minute }

// Validate refuses limits that protect nothing, or that block after one typing error.
func (l LoginLimits) Validate() error {
	switch {
	case l.MaxAttempts < 3 || l.MaxAttempts > 100:
		return errors.New("login_max_attempts must be between 3 and 100")
	case l.MaxAttemptsPerAddress < l.MaxAttempts || l.MaxAttemptsPerAddress > 1000:
		return errors.New("login_max_attempts_per_address must be between login_max_attempts and 1000")
	case l.WindowMinutes < 1 || l.WindowMinutes > 1440:
		return errors.New("login_window_minutes must be between 1 and 1440")
	}
	return nil
}

// AuthenticationSettings is the row of authentication_settings: what an administrator chooses
// on the page "Authentication".
type AuthenticationSettings struct {
	PasswordPolicy
	LoginLimits
	APITokenSettings
}

// Validate checks every setting.
func (s AuthenticationSettings) Validate() error {
	if err := s.PasswordPolicy.Validate(); err != nil {
		return err
	}
	if err := s.LoginLimits.Validate(); err != nil {
		return err
	}
	return s.APITokenSettings.Validate()
}

// authenticationColumn binds a column to its field, for the read and for the write.
type authenticationColumn struct {
	name  string
	field any
}

func (s *AuthenticationSettings) columns() []authenticationColumn {
	return []authenticationColumn{
		{"password_min_length", &s.MinLength},
		{"password_require_upper", &s.RequireUpper},
		{"password_require_lower", &s.RequireLower},
		{"password_require_digit", &s.RequireDigit},
		{"password_require_special", &s.RequireSpecial},
		{"password_refuse_personal", &s.RefusePersonal},
		{"password_history", &s.History},
		{"password_max_age_days", &s.MaxAgeDays},
		{"password_change_at_first_sign_in", &s.ChangeAtFirstSignIn},
		{"login_max_attempts", &s.MaxAttempts},
		{"login_max_attempts_per_address", &s.MaxAttemptsPerAddress},
		{"login_window_minutes", &s.WindowMinutes},
		{"api_token_max_days", &s.APITokenMaxDays},
	}
}

// Values returns the settings as text, by name, for the audit.
func (s AuthenticationSettings) Values() map[string]string {
	values := map[string]string{}
	for _, c := range s.columns() {
		values[c.name] = fmt.Sprint(reflect.ValueOf(c.field).Elem())
	}
	return values
}

// ReadAuthenticationSettings returns the settings. An error must not be taken for "no rule".
func ReadAuthenticationSettings(db *sql.DB) (AuthenticationSettings, error) {
	var s AuthenticationSettings
	var names []string
	var fields []any
	for _, c := range s.columns() {
		names, fields = append(names, c.name), append(fields, c.field)
	}
	err := db.QueryRow(`SELECT ` + strings.Join(names, ", ") + ` FROM authentication_settings WHERE id = 1`).Scan(fields...)
	return s, err
}

// SaveAuthenticationSettings writes the settings, and removes the previous passwords that the
// rule no longer needs.
func SaveAuthenticationSettings(db *sql.DB, s AuthenticationSettings) error {
	if err := s.Validate(); err != nil {
		return err
	}
	var sets []string
	var values []any
	for _, c := range s.columns() {
		sets = append(sets, c.name+" = ?")
		values = append(values, reflect.ValueOf(c.field).Elem().Interface())
	}
	return inTx(db, func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE authentication_settings SET `+strings.Join(sets, ", ")+` WHERE id = 1`, values...)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n != 1 {
			return errors.New("the row of authentication_settings is missing")
		}
		_, err = tx.Exec(`DELETE FROM password_history WHERE id IN (
			SELECT id FROM (SELECT id, ROW_NUMBER() OVER (PARTITION BY user_id ORDER BY id DESC) AS rank_of_user FROM password_history) h
			WHERE rank_of_user > ?)`, s.History)
		return err
	})
}
