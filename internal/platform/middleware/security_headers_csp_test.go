package middleware

import (
	"regexp"
	"strings"
	"testing"
)

// TestCSPDisallowsInlineScript guards the consoole hardening: every page script
// is an external file, so script-src must be 'self' only and must not allow
// 'unsafe-inline' (which would let an injected inline script execute).
func TestCSPDisallowsInlineScript(t *testing.T) {
	script := regexp.MustCompile(`script-src[^;]*`).FindString(securityHeadersCSP)
	if !strings.Contains(script, "'self'") {
		t.Errorf("script-src must allow 'self': %s", script)
	}
	if strings.Contains(script, "'unsafe-inline'") {
		t.Errorf("script-src must NOT allow 'unsafe-inline': %s", script)
	}
}
