package store

import (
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

const (
	// Each previous password is compared with bcrypt, which is slow on purpose.
	HighestPasswordHistory    = 24
	HighestPasswordMaxAgeDays = 3650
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
	// History is the number of previous passwords that cannot be used again, 0 for none.
	History int `json:"password_history"`
	// MaxAgeDays is the age at which a new password is asked for, 0 for never.
	MaxAgeDays int `json:"password_max_age_days"`
	// ChangeAtFirstSignIn asks for a new password after an administrator chose one.
	ChangeAtFirstSignIn bool `json:"password_change_at_first_sign_in"`
}

// DefaultPasswordPolicy is the policy of a new server, and of a server after its update.
func DefaultPasswordPolicy() PasswordPolicy {
	return PasswordPolicy{MinLength: 12, RefusePersonal: true, ChangeAtFirstSignIn: true}
}

// Validate refuses a policy that is too weak, or that nobody could meet.
func (p PasswordPolicy) Validate() error {
	if p.MinLength < LowestPasswordMinLength || p.MinLength > HighestPasswordMinLength {
		return fmt.Errorf("password_min_length must be between %d and %d", LowestPasswordMinLength, HighestPasswordMinLength)
	}
	if p.History < 0 || p.History > HighestPasswordHistory {
		return fmt.Errorf("password_history must be between 0 and %d", HighestPasswordHistory)
	}
	if p.MaxAgeDays < 0 || p.MaxAgeDays > HighestPasswordMaxAgeDays {
		return fmt.Errorf("password_max_age_days must be between 0 and %d", HighestPasswordMaxAgeDays)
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
	if p.History > 0 {
		texts = append(texts, p.HistoryRule())
	}
	return texts
}

// HistoryRule is the rule on the previous passwords, in words. Check does not apply it: it
// needs the hashes of the account.
func (p PasswordPolicy) HistoryRule() string {
	return fmt.Sprintf("neither the current password nor one of the %d before it", p.History)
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
