package names

import (
	"errors"
	"testing"
)

// TestAgentID covers valid and hostile agent ids.
func TestAgentID(t *testing.T) {
	valid := []string{
		"11111111-1111-1111-1111-111111111111",
		"AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA",
		"00000000-0000-0000-0000-000000000000",
	}
	for _, s := range valid {
		if err := AgentID(s); err != nil {
			t.Errorf("AgentID(%q) = %v, want nil", s, err)
		}
	}
	hostile := []string{
		"", "node-1", "n", "web-01",
		"11111111111111111111111111111111",      // 32 hex, no dashes
		"11111111-1111-1111-1111-11111111111",   // 11 at the end
		"11111111-1111-1111-1111-111111111111'", // trailing quote
		"' OR '1'='1", "a b", "..", "..\\..",
		"CON", "CON" + stringsRepeat("a", 200),
	}
	for _, s := range hostile {
		if err := AgentID(s); err == nil {
			t.Errorf("AgentID(%q) = nil, want error", s)
		}
	}
}

// TestConfigName covers the acceptance table with hostile names.
func TestConfigName(t *testing.T) {
	valid := []string{
		"web", "web-01", "web_01", "web.01", "a", "A", "0",
		"config-with-hyphens.and-dots", "xPSDesiredStateConfiguration",
	}
	for _, s := range valid {
		if err := ConfigName(s); err != nil {
			t.Errorf("ConfigName(%q) = %v, want nil", s, err)
		}
	}
	hostile := []string{
		"", "my config", "web'", "web\"", "web;", "web&", "web=", "web?",
		"..", ".", "a/b", "a\\b", "a:b", "a*b", "a?b", "a<b", "a>b", "a|b",
		"CON", "con", "Nul", "COM1", "lpt9", // reserved names
		"web.", "web..", "trailing-dot.", // trailing dot
		stringsRepeat("a", 129),     // over length
		"config\u00e9", "caf\u00e9", // unicode tricks
		"",                    // empty
		" -",                  // leading/trailing space
		"with/unicode/\u202e", // bidi override
	}
	for _, s := range hostile {
		if err := ConfigName(s); err == nil {
			t.Errorf("ConfigName(%q) = nil, want error", s)
		}
	}
}

// TestModuleNameVersion covers module name and version validation.
func TestModuleNameVersion(t *testing.T) {
	for _, s := range []string{"xPSDesiredStateConfiguration", "PSDesiredStateConfiguration", "a", "networking"} {
		if err := ModuleName(s); err != nil {
			t.Errorf("ModuleName(%q) = %v, want nil", s, err)
		}
	}
	for _, s := range []string{"", "a b", "..", ".", "a/b", "CON", "x;y", stringsRepeat("a", 129)} {
		if err := ModuleName(s); err == nil {
			t.Errorf("ModuleName(%q) = nil, want error", s)
		}
	}
	for _, s := range []string{"1.0", "2.0.0", "1.2.3.4", "1.0-beta", "10.20"} {
		if err := ModuleVersion(s); err != nil {
			t.Errorf("ModuleVersion(%q) = %v, want nil", s, err)
		}
	}
	for _, s := range []string{"", "..", ".", "a/b", "1.0 ", "1.0/2", stringsRepeat("a", 65)} {
		if err := ModuleVersion(s); err == nil {
			t.Errorf("ModuleVersion(%q) = nil, want error", s)
		}
	}
}

// TestChecksum covers hex and base64 digests and rejects hostile values.
func TestChecksum(t *testing.T) {
	for _, s := range []string{
		"abcdef", "ABCDEF", "0123456789abcdef",
		"ABC123==", "aGVsbG8=", // base64
		"", // empty is rejected below
	} {
		if s == "" {
			continue
		}
		if err := Checksum(s); err != nil {
			t.Errorf("Checksum(%q) = %v, want nil", s, err)
		}
	}
	for _, s := range []string{"", "'", "..", "a b", "a&b", "a?b", "a#b", "a=b", "a;b", stringsRepeat("a", 257)} {
		if err := Checksum(s); err == nil {
			t.Errorf("Checksum(%q) = nil, want error", s)
		}
	}
}

// TestJobID covers job id validation.
func TestJobID(t *testing.T) {
	if err := JobID("11111111-1111-1111-1111-111111111111"); err != nil {
		t.Errorf("JobID(valid) = %v, want nil", err)
	}
	if err := JobID("job-1"); err == nil {
		t.Errorf("JobID(job-1) = nil, want error")
	}
}

// TestIsReservedDeviceName covers the reserved-name table.
func TestIsReservedDeviceName(t *testing.T) {
	for _, s := range []string{"CON", "con", "Nul", "AUX", "PRN", "com1", "LPT9"} {
		if !IsReservedDeviceName(s) {
			t.Errorf("IsReservedDeviceName(%q) = false, want true", s)
		}
	}
	for _, s := range []string{"web", "conf", "com10", "lpt0", "console", "nullable"} {
		if IsReservedDeviceName(s) {
			t.Errorf("IsReservedDeviceName(%q) = true, want false", s)
		}
	}
}

// TestErrorIsTyped ensures the validation error is distinguishable.
func TestErrorIsTyped(t *testing.T) {
	err := ConfigName("web'")
	var verr *Error
	if !errors.As(err, &verr) {
		t.Fatalf("ConfigName error %v is not a *names.Error", err)
	}
	if verr.Field != "configuration name" {
		t.Fatalf("Field = %q, want configuration name", verr.Field)
	}
}

// TestValidate runs the multi-field convenience helper.
func TestValidate(t *testing.T) {
	if err := Validate(map[string]string{
		"agent id":           "11111111-1111-1111-1111-111111111111",
		"configuration name": "web",
	}); err != nil {
		t.Errorf("Validate(valid) = %v, want nil", err)
	}
	if err := Validate(map[string]string{"configuration name": "bad name"}); err == nil {
		t.Errorf("Validate(hostile) = nil, want error")
	}
}

func stringsRepeat(s string, n int) string {
	out := make([]byte, 0, len(s)*n)
	for i := 0; i < n; i++ {
		out = append(out, s...)
	}
	return string(out)
}
