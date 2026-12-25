package service

import (
	"strings"
	"testing"
)

// FuzzValidNodeName fuzzes the SEC2/F5 node-name validator with arbitrary
// attacker-controlled strings. Property: a name the validator ACCEPTS must
// contain none of `/`, `\`, `..`, NUL or whitespace, be 1..63 characters long,
// and use only the allowed ASCII charset [A-Za-z0-9._-]. Any string that
// obviously violates a rule must be rejected. The validator is given to the
// DSC compiler and used as a filesystem path component, so it must never accept
// a traversal or shell-metacharacter sequence.
func FuzzValidNodeName(f *testing.F) {
	for _, s := range []string{
		"web-01", "node-01", "RWAPPSAIGUI001", "web-prod-01.corp.example.com",
		"a", "a.b_c-d", strings.Repeat("a", 63),
		"", `..\..\x`, "a\\b", "a/b", "a..b", "..", "a b", "a;b", "a\nb",
		"a\tb", "has\x00nul", ".leading", "trailing.", "-lead", "trail-",
		"café", "agent\u00a0name", strings.Repeat("a", 64), strings.Repeat("a", 300),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		ok := ValidNodeName(s)
		bad := strings.Contains(s, "..") || strings.ContainsAny(s, "/\\\x00\n\r\t ") || len(s) > 63
		if ok && bad {
			t.Fatalf("ValidNodeName(%q)=true but the name is unsafe (forbidden char / traversal / too long)", s)
		}
		if ok {
			if len(s) < 1 || len(s) > 63 {
				t.Fatalf("ValidNodeName(%q)=true but length %d not in [1,63]", s, len(s))
			}
			for i := 0; i < len(s); i++ {
				c := s[i]
				switch {
				case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
				case c == '.' || c == '_' || c == '-':
				default:
					t.Fatalf("ValidNodeName(%q)=true but byte %q is outside [A-Za-z0-9._-]", s, c)
				}
			}
		}
	})
}
