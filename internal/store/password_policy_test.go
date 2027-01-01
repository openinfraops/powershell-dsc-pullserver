package store

import (
	"strings"
	"testing"
)

func TestPasswordPolicyCheck(t *testing.T) {
	policy := DefaultPasswordPolicy()
	strict := policy
	strict.RequireUpper, strict.RequireLower, strict.RequireDigit, strict.RequireSpecial = true, true, true, true
	personal := []string{"Jean-Luc", "Éa", "Dupont", "j.dupont@example.com"}
	for _, tc := range []struct {
		name, password string
		policy         PasswordPolicy
		want           []string // one word of each rule that is not met
	}{
		{"long enough", "correct horse", policy, nil},
		{"12 characters", "abcdefghijkl", policy, nil},
		{"11 characters", "abcdefghijk", policy, []string{"12 characters"}},
		{"characters, not bytes", "éééééééééééé", policy, nil},
		{"11 characters of 2 bytes", "ééééééééééé", policy, []string{"12 characters"}},
		{"72 bytes", strings.Repeat("a", 72), policy, nil},
		{"73 bytes", strings.Repeat("a", 73), policy, []string{"72 bytes"}},
		{"74 bytes, 37 characters", strings.Repeat("é", 37), policy, []string{"72 bytes"}},
		{"last name, another case", "my-DUPONT-password", policy, []string{"name"}},
		{"first part of the e-mail", "xx-J.Dupont-xxxx", policy, []string{"name"}},
		{"a very short name is ignored", "a phrase with éa inside", policy, nil},
		{"every rule at once", "ab", strict, []string{"12 characters", "upper", "digit", "special"}},
		{"no lower case", "ABCDEFGH-1234", strict, []string{"lower"}},
		{"strict and correct", "Abcdefgh-1234", strict, nil},
		{"letters with accents", "ÉCOLE-école-12", strict, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.policy.Check(tc.password, personal...)
			if len(got) != len(tc.want) {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
			for i, word := range tc.want {
				if !strings.Contains(got[i], word) {
					t.Errorf("rule %d: %q does not contain %q", i, got[i], word)
				}
				if strings.Contains(got[i], tc.password) {
					t.Errorf("the rule repeats the password: %q", got[i])
				}
			}
		})
	}

	off := policy
	off.RefusePersonal = false
	if got := off.Check("my-DUPONT-password", personal...); got != nil {
		t.Errorf("rule on names off: %q", got)
	}
}

func TestPasswordPolicyValidate(t *testing.T) {
	for length, ok := range map[int]bool{0: false, 7: false, 8: true, 12: true, 30: true, 31: false} {
		p := DefaultPasswordPolicy()
		p.MinLength = length
		if err := p.Validate(); (err == nil) != ok {
			t.Errorf("minimum length %d: %v", length, err)
		}
	}
}
