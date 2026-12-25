package dsc

import (
	"strings"
	"testing"
)

// TestValidReregistrationMode covers the accepted / refused re-registration
// policy modes, including case and whitespace normalization.
func TestValidReregistrationMode(t *testing.T) {
	cases := []struct {
		mode string
		want bool
	}{
		// Accepted values.
		{"deny", true},
		{"approval", true},
		{"proof", true},
		{"window", true},
		{"allow", true},
		// Case-insensitive.
		{"DENY", true},
		{"Approval", true},
		{"ALLOW", true},
		// Whitespace-trimmed.
		{"  deny  ", true},
		{"\tapproval\n", true},
		// Refused values.
		{"", false},
		{"strict", false},
		{"lax", false},
		{"unknown", false},
		{"Approve", false}, // not exactly "approval"
		{"denied", false},
		{"allow-extra", false},
	}
	for _, c := range cases {
		if got := ValidReregistrationMode(c.mode); got != c.want {
			t.Errorf("ValidReregistrationMode(%q) = %v, want %v", c.mode, got, c.want)
		}
	}
}

// TestValidReregistrationModeNormalization ensures the comparison is not only
// case-insensitive but also trims surrounding whitespace, so a user-supplied
// value from the settings form is normalized before it is persisted/compared.
func TestValidReregistrationModeNormalization(t *testing.T) {
	for _, in := range []string{"Deny", "APPROVAL", " Proof ", "  window\t"} {
		if !ValidReregistrationMode(in) {
			t.Errorf("normalization: ValidReregistrationMode(%q) should be true", in)
		}
		// The production code also lowercases/trims before switch, so confirm the
		// normalized form is symmetric.
		if !ValidReregistrationMode(strings.ToLower(strings.TrimSpace(in))) {
			t.Errorf("normalization: ValidReregistrationMode(%q) should be true after normalize", in)
		}
	}
}

// TestValidRegistrationValidationMode covers the accepted / refused registration
// validation modes.
func TestValidRegistrationValidationMode(t *testing.T) {
	cases := []struct {
		mode string
		want bool
	}{
		{"lax", true},
		{"strict", true},
		{"LAX", true},
		{"Strict", true},
		{"  strict  ", true},
		{"", false},
		{"deny", false},
		{"approval", false},
		{"unknown", false},
		{"permissive", false},
	}
	for _, c := range cases {
		if got := ValidRegistrationValidationMode(c.mode); got != c.want {
			t.Errorf("ValidRegistrationValidationMode(%q) = %v, want %v", c.mode, got, c.want)
		}
	}
}
