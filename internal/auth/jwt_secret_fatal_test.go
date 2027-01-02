package auth

import (
	"os"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
)

// These tests cover the fail-closed JWT secret check (guessable shared secret =>
// the server refuses to start) at GHSA level. They live in their own file so the
// "strong fixture" tests in security_check_test.go are left untouched.

func fatalErrorsContainJWT(t *testing.T, errs []string) bool {
	t.Helper()
	for _, e := range errs {
		if strings.Contains(e, "JWT") {
			return true
		}
	}
	return false
}

func TestFatalSecurityErrorsEmptyJWTSecretAllowed(t *testing.T) {
	// An empty secret is handled at the point of use (the middleware/login flow
	// refuse to sign or verify), so it is not a forgery vector and must not be
	// fatal.
	os.Unsetenv("JWT_SECRET")
	cfg := &config.AppConfig{}
	if errs := FatalSecurityErrors(cfg); fatalErrorsContainJWT(t, errs) {
		t.Fatalf("empty JWT secret must not be fatal, got %v", errs)
	}
}

func TestFatalSecurityErrorsShortJWTSecretFails(t *testing.T) {
	os.Unsetenv("JWT_SECRET")
	cfg := &config.AppConfig{}
	cfg.WebUI.SharedAccessSecret = "abc"
	errs := FatalSecurityErrors(cfg)
	if len(errs) == 0 || !fatalErrorsContainJWT(t, errs) {
		t.Fatalf("expected a JWT fatal error for a short secret, got %v", errs)
	}
	if !strings.Contains(errs[0], "Refusing to start (fail-closed)") {
		t.Fatalf("expected a fail-closed message, got %q", errs[0])
	}
}

func TestFatalSecurityErrorsPlaceholderJWTSecretFails(t *testing.T) {
	os.Unsetenv("JWT_SECRET")
	cfg := &config.AppConfig{}
	cfg.WebUI.SharedAccessSecret = "example-shared-secret"
	if errs := FatalSecurityErrors(cfg); !fatalErrorsContainJWT(t, errs) {
		t.Fatalf("expected a JWT fatal error for a placeholder secret, got %v", errs)
	}
}

func TestFatalSecurityErrorsLowDiversityJWTSecretFails(t *testing.T) {
	os.Unsetenv("JWT_SECRET")
	cfg := &config.AppConfig{}
	cfg.WebUI.SharedAccessSecret = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if errs := FatalSecurityErrors(cfg); !fatalErrorsContainJWT(t, errs) {
		t.Fatalf("expected a JWT fatal error for a low-diversity secret, got %v", errs)
	}
}

func TestFatalSecurityErrorsStrongJWTSecretAllowed(t *testing.T) {
	os.Unsetenv("JWT_SECRET")
	cfg := &config.AppConfig{}
	cfg.WebUI.SharedAccessSecret = "pQw8vZ3rT6sJkL2xQ9eBfG7hN1uVtX4yC5zR8aW0sD3mPqE6bH0jKfL9nS2tU7vY1"
	if errs := FatalSecurityErrors(cfg); fatalErrorsContainJWT(t, errs) {
		t.Fatalf("a strong JWT secret must not be fatal, got %v", errs)
	}
}

func TestFatalSecurityErrorsJWTSecretOverrideValidated(t *testing.T) {
	// A weak config secret is overridden by a strong JWT_SECRET env value: the
	// effective key is strong, so it must not be fatal.
	cfg := &config.AppConfig{}
	cfg.WebUI.SharedAccessSecret = "example-shared-secret" // weak config
	t.Setenv("JWT_SECRET", "pQw8vZ3rT6sJkL2xQ9eBfG7hN1uVtX4yC5zR8aW0sD3mPqE6bH0jKfL9nS2tU7vY1")
	if errs := FatalSecurityErrors(cfg); fatalErrorsContainJWT(t, errs) {
		t.Fatalf("a strong JWT_SECRET override must not be fatal, got %v", errs)
	}
}

func TestFatalSecurityErrorsWeakJWTSecretOverrideFails(t *testing.T) {
	// A weak JWT_SECRET override is the effective key and must fail closed.
	cfg := &config.AppConfig{}
	cfg.WebUI.SharedAccessSecret = "pQw8vZ3rT6sJkL2xQ9eBfG7hN1uVtX4yC5zR8aW0sD3mPqE6bH0jKfL9nS2tU7vY1" // strong config
	t.Setenv("JWT_SECRET", "changeme")
	if errs := FatalSecurityErrors(cfg); !fatalErrorsContainJWT(t, errs) {
		t.Fatalf("a weak JWT_SECRET override must be fatal, got %v", errs)
	}
}
