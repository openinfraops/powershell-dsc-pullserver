package auth

import (
	"testing"

	"github.com/golang-jwt/jwt/v5"
	samlsp "github.com/crewjam/saml/samlsp"
)

// activeTestMiddleware returns a non-nil SAML middleware so tests can simulate a
// live SAML runtime without performing a real metadata fetch.
func activeTestMiddleware(t *testing.T) *samlsp.Middleware {
	t.Helper()
	return &samlsp.Middleware{}
}

// resetSamlRuntime clears the live middleware and issuer so tests are isolated.
func resetSamlRuntime(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		SetSamlMiddleware(nil)
		SetSamlIdPIssuer("")
	})
}

func TestSamlIssuedSessionRevoked_NonSamlTokenNotRevoked(t *testing.T) {
	resetSamlRuntime(t)
	SetSamlMiddleware(activeTestMiddleware(t))
	SetSamlIdPIssuer("https://idp.example")
	claims := jwt.MapClaims{"sub": "u@example.test", "role": "user"}
	if SamlIssuedSessionRevoked(claims) {
		t.Fatal("a non-SAML session must not be revoked")
	}
}

func TestSamlIssuedSessionRevoked_ActiveMatchingIssuerNotRevoked(t *testing.T) {
	resetSamlRuntime(t)
	SetSamlMiddleware(activeTestMiddleware(t))
	SetSamlIdPIssuer("https://idp.example")
	claims := jwt.MapClaims{"sub": "u@example.test", "role": "user", "src": "saml", "saml_issuer": "https://idp.example"}
	if SamlIssuedSessionRevoked(claims) {
		t.Fatal("a current SAML session with a matching issuer must not be revoked")
	}
}

func TestSamlIssuedSessionRevoked_DisabledRevokesAllSamlSessions(t *testing.T) {
	resetSamlRuntime(t)
	// SAML disabled at runtime: no live middleware installed.
	SetSamlMiddleware(nil)
	SetSamlIdPIssuer("")
	claims := jwt.MapClaims{"sub": "u@example.test", "role": "user", "src": "saml", "saml_issuer": "https://idp.example"}
	if !SamlIssuedSessionRevoked(claims) {
		t.Fatal("a SAML session must be revoked when SAML is disabled at runtime")
	}
}

func TestSamlIssuedSessionRevoked_RotatedIssuerRevokesStaleSession(t *testing.T) {
	resetSamlRuntime(t)
	SetSamlMiddleware(activeTestMiddleware(t))
	// Trust rotated: the current issuer differs from the one the session was
	// minted under.
	SetSamlIdPIssuer("https://new-idp.example")
	claims := jwt.MapClaims{"sub": "u@example.test", "role": "user", "src": "saml", "saml_issuer": "https://old-idp.example"}
	if !SamlIssuedSessionRevoked(claims) {
		t.Fatal("a SAML session minted under a rotated trust must be revoked")
	}
}

func TestSamlIssuedSessionRevoked_MissingIssuerRevoked(t *testing.T) {
	resetSamlRuntime(t)
	SetSamlMiddleware(activeTestMiddleware(t))
	SetSamlIdPIssuer("https://idp.example")
	claims := jwt.MapClaims{"sub": "u@example.test", "role": "user", "src": "saml"}
	if !SamlIssuedSessionRevoked(claims) {
		t.Fatal("a SAML session with no recorded issuer must be revoked (cannot be trusted)")
	}
}

func TestSamlActive_ReflectsLiveMiddleware(t *testing.T) {
	resetSamlRuntime(t)
	SetSamlMiddleware(nil)
	if SamlActive() {
		t.Fatal("expected inactive with no live middleware")
	}
	SetSamlMiddleware(activeTestMiddleware(t))
	if !SamlActive() {
		t.Fatal("expected active with a live middleware")
	}
}
