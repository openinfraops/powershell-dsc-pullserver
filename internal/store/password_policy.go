package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits of the setting "minimum length". The highest one is the length of the password that
// init-bootstrap-admin generates: that password always meets the policy.
const (
	LowestPasswordMinLength  = 8
	HighestPasswordMinLength = 30
)

// maxPasswordBytes is the limit of bcrypt.
const maxPasswordBytes = 72

// shortestPersonalData is the length from which a name is looked for in a password: a very
// short one is in too many words.
const shortestPersonalData = 3

// PasswordPolicy is what a password of a local account must meet when it is set (#74). The
// passwords that already exist are not concerned.
type PasswordPolicy struct {
	MinLength      int  `json:"password_min_length"`
	RequireUpper   bool `json:"password_require_upper"`
	RequireLower   bool `json:"password_require_lower"`
	RequireDigit   bool `json:"password_require_digit"`
	RequireSpecial bool `json:"password_require_special"`
	RefusePersonal bool `json:"password_refuse_personal"`
}

// DefaultPasswordPolicy is the policy of a new server, and of a server after its update.
func DefaultPasswordPolicy() PasswordPolicy {
	return PasswordPolicy{MinLength: 12, RefusePersonal: true}
}

// Validate refuses a policy that is too weak, or that nobody could meet.
func (p PasswordPolicy) Validate() error {
	if p.MinLength < LowestPasswordMinLength || p.MinLength > HighestPasswordMinLength {
		return fmt.Errorf("password_min_length must be between %d and %d", LowestPasswordMinLength, HighestPasswordMinLength)
	}
	return nil
}

// Check returns the rules that the password does not meet, nil when it is accepted. personal
// is the names and the e-mail of the account. The rules never contain the password.
func (p PasswordPolicy) Check(password string, personal ...string) []string {
	var unmet []string
	for _, rule := range p.rules() {
		if !rule.met(password, personal) {
			unmet = append(unmet, rule.text)
		}
	}
	return unmet
}

// Rules returns every rule of the policy, to show them before a password is typed.
func (p PasswordPolicy) Rules() []string {
	var texts []string
	for _, rule := range p.rules() {
		texts = append(texts, rule.text)
	}
	return texts
}

type passwordRule struct {
	text string
	met  func(password string, personal []string) bool
}

func (p PasswordPolicy) rules() []passwordRule {
	contains := func(kind func(rune) bool) func(string, []string) bool {
		return func(password string, _ []string) bool { return strings.ContainsFunc(password, kind) }
	}
	rules := []passwordRule{{fmt.Sprintf("at least %d characters", p.MinLength), func(password string, _ []string) bool {
		return utf8.RuneCountInString(password) >= p.MinLength
	}}}
	for _, optional := range []struct {
		on   bool
		rule passwordRule
	}{
		{p.RequireUpper, passwordRule{"an upper case letter", contains(unicode.IsUpper)}},
		{p.RequireLower, passwordRule{"a lower case letter", contains(unicode.IsLower)}},
		{p.RequireDigit, passwordRule{"a digit", contains(unicode.IsDigit)}},
		{p.RequireSpecial, passwordRule{"a special character", contains(func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })}},
		{p.RefusePersonal, passwordRule{"no name or e-mail of the user in it", hasNoPersonalData}},
	} {
		if optional.on {
			rules = append(rules, optional.rule)
		}
	}
	return append(rules, passwordRule{
		fmt.Sprintf("at most %d bytes (a letter with an accent counts for two)", maxPasswordBytes),
		func(password string, _ []string) bool { return len(password) <= maxPasswordBytes },
	})
}

func hasNoPersonalData(password string, personal []string) bool {
	password = strings.ToLower(password)
	for _, data := range personal {
		data, _, _ = strings.Cut(strings.ToLower(strings.TrimSpace(data)), "@")
		if utf8.RuneCountInString(data) >= shortestPersonalData && strings.Contains(password, data) {
			return false
		}
	}
	return true
}

// ReadPasswordPolicy returns the policy that the administrators chose. An error must not be
// taken for "no rule".
func ReadPasswordPolicy(db *sql.DB) (PasswordPolicy, error) {
	var p PasswordPolicy
	err := db.QueryRow(`SELECT password_min_length, password_require_upper, password_require_lower, password_require_digit, password_require_special, password_refuse_personal
		FROM authentication_settings WHERE id = 1`).Scan(&p.MinLength, &p.RequireUpper, &p.RequireLower, &p.RequireDigit, &p.RequireSpecial, &p.RefusePersonal)
	return p, err
}

// SavePasswordPolicy writes the policy read by ReadPasswordPolicy.
func SavePasswordPolicy(db *sql.DB, p PasswordPolicy) error {
	if err := p.Validate(); err != nil {
		return err
	}
	res, err := db.Exec(`UPDATE authentication_settings SET password_min_length = ?, password_require_upper = ?, password_require_lower = ?, password_require_digit = ?, password_require_special = ?, password_refuse_personal = ? WHERE id = 1`,
		p.MinLength, p.RequireUpper, p.RequireLower, p.RequireDigit, p.RequireSpecial, p.RefusePersonal)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return errors.New("the row of authentication_settings is missing")
	}
	return nil
}
