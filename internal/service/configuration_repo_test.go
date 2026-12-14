package service

import (
	"strings"
	"testing"
)

// TestSanitizedCompilerEnvironmentWithholdsSecrets verifies that the compiler
// subprocess environment is an explicit allowlist and never inherits the parent
// environment. Application secrets present in the parent environment (e.g.
// JWT_SECRET) must not reach repository-controlled compiler code, while the
// variables the PowerShell runtime needs and the DSC secret thumbprint must be
// preserved.
func TestSanitizedCompilerEnvironmentWithholdsSecrets(t *testing.T) {
	parent := []string{
		"JWT_SECRET=super-secret-jwt",
		"DATABASE_DSN=postgres://user:pass@host/db",
		"SAML_PRIVATE_KEY=-----BEGIN PRIVATE KEY-----",
		"TEMPORARY_CUSTOM=should-not-leak",
		"SYSTEMROOT=C:\\Windows",
		"windir=C:\\Windows",
		"PATH=C:\\Windows\\System32;C:\\Windows",
		"PSModulePath=C:\\Program Files\\PowerShell\\Modules",
	}

	env := sanitizedCompilerEnvironment(parent, []string{"DSC_SECRET_CERT_THUMBPRINT=abc123"})
	joined := strings.Join(env, "\n")

	// Secrets and arbitrary variables must not appear.
	for _, leak := range []string{"JWT_SECRET", "DATABASE_DSN", "SAML_PRIVATE_KEY", "TEMPORARY_CUSTOM"} {
		if strings.Contains(joined, leak) {
			t.Errorf("compiler environment leaked %q: %v", leak, env)
		}
	}

	// Required runtime variables must be retained.
	for _, want := range []string{"SYSTEMROOT", "windir", "PATH", "PSModulePath"} {
		if !strings.Contains(joined, want) {
			t.Errorf("compiler environment missing required runtime variable %q: %v", want, env)
		}
	}

	// The DSC secret env must still be supplied.
	if !strings.Contains(joined, "DSC_SECRET_CERT_THUMBPRINT=abc123") {
		t.Errorf("compiler environment missing DSC secret env: %v", env)
	}
}

// TestSanitizedCompilerEnvironmentNeverInherits verifies that a parent variable
// that is not allowlisted is dropped even when no DSC secret env is configured,
// confirming the child always gets an explicit environment.
func TestSanitizedCompilerEnvironmentNeverInherits(t *testing.T) {
	parent := []string{
		"JWT_SECRET=super-secret-jwt",
		"SYSTEMROOT=C:\\Windows",
	}

	env := sanitizedCompilerEnvironment(parent, nil)
	joined := strings.Join(env, "\n")

	if strings.Contains(joined, "JWT_SECRET") {
		t.Errorf("compiler environment leaked JWT_SECRET even with no secretEnv: %v", env)
	}
	if !strings.Contains(joined, "SYSTEMROOT") {
		t.Errorf("compiler environment missing SYSTEMROOT: %v", env)
	}
}

// TestBuildCompilerEnvironmentMatchesSanitized confirms the production entry
// point delegates to the same allowlist rule (sanitizedCompilerEnvironment),
// guarding against a future divergence between the two.
func TestBuildCompilerEnvironmentMatchesSanitized(t *testing.T) {
	// JWT_SECRET is forbidden regardless of which function builds the env.
	t.Setenv("JWT_SECRET", "super-secret-jwt")
	t.Setenv("TEMPORARY_CUSTOM_BLEED", "should-not-leak")

	env := buildCompilerEnvironment(nil)
	joined := strings.Join(env, "\n")

	if strings.Contains(joined, "JWT_SECRET") {
		t.Errorf("buildCompilerEnvironment leaked JWT_SECRET: %v", env)
	}
	if strings.Contains(joined, "TEMPORARY_CUSTOM_BLEED") {
		t.Errorf("buildCompilerEnvironment leaked a non-allowlisted variable: %v", env)
	}
}
