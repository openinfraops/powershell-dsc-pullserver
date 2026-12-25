package service

import (
	"strings"
	"testing"
)

// TestValidNodeName covers the SEC2/F5 node-name validator (the single source of
// truth shared with internal/dsc, internal/store and Compile-Configurations.ps1).
// Safe names (FQDN, NetBIOS) pass; names that would escape the output directory or
// be handed to the compiler unsanitized are rejected.
func TestValidNodeName(t *testing.T) {
	valid := []string{
		"web-01",
		"node-01",
		"RWAPPSAIGUI001",
		"web-prod-01.corp.example.com", // FQDN
		"WEB01",                        // NetBIOS
		"a",                            // single char
		"a.b_c-d",
		strings.Repeat("a", 63), // 63-char name (upper bound)
	}
	for _, s := range valid {
		if !ValidNodeName(s) {
			t.Errorf("ValidNodeName(%q) = false, want true", s)
		}
	}

	invalid := []string{
		"",                       // empty
		`..\..\x`,                // traversal (backslash + dots)
		`a\b`,                    // backslash separator
		"a/b",                    // path separator
		"a..b",                   // traversal sequence inside
		"..",                     // traversal
		"a b",                    // space
		"a;b",                    // semicolon
		"$(x)",                   // shell metacharacters / command substitution
		"has\x00nul",             // NUL
		".leading-dot",           // leading dot
		"trailing-dot.",          // trailing dot
		"-leading-dash",          // leading dash
		"trailing-dash-",         // trailing dash
		"café",                   // non-ASCII
		"agent\u00a0name",        // non-breaking space (unicode lookalike)
		strings.Repeat("a", 64),  // 64+ chars (too long)
		strings.Repeat("a", 300), // far too long
	}
	for _, s := range invalid {
		if ValidNodeName(s) {
			t.Errorf("ValidNodeName(%q) = true, want false", s)
		}
	}
}
