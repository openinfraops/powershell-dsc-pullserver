package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestIsStateChangingMethod(t *testing.T) {
	methods := []struct {
		method string
		want   bool
	}{
		{http.MethodPost, true},
		{http.MethodPut, true},
		{http.MethodPatch, true},
		{http.MethodDelete, true},
		{http.MethodGet, false},
		{http.MethodHead, false},
		{http.MethodOptions, false},
	}
	for _, m := range methods {
		if got := isStateChangingMethod(m.method); got != m.want {
			t.Fatalf("isStateChangingMethod(%q) = %v, want %v", m.method, got, m.want)
		}
	}
}

func TestVerifySameOriginRequest_SameHost(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/modules/upload", nil)
	req.Host = "dsc-console.boursorama.fr"
	req.Header.Set("Origin", "https://dsc-console.boursorama.fr")
	w := httptest.NewRecorder()
	if !verifySameOriginRequest(w, req) {
		t.Fatalf("same-origin request must be accepted")
	}
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
}

// TestVerifySameOriginRequest_SiblingSubdomain covers the reported attack: a
// hostile same-site sibling origin posting with the admin's cookie. SameSite=Lax
// does not block it, but the origin host differs from the server host, so it
// must be rejected.
func TestVerifySameOriginRequest_SiblingSubdomain(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/modules/upload", nil)
	req.Host = "dsc-console.boursorama.fr"
	req.Header.Set("Origin", "https://evil.boursorama.fr")
	w := httptest.NewRecorder()
	if verifySameOriginRequest(w, req) {
		t.Fatalf("cross-origin sibling request must be rejected")
	}
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", w.Code)
	}
}

func TestVerifySameOriginRequest_RefererFallback(t *testing.T) {
	// No Origin header: fall back to Referer.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/modules/upload", nil)
	req.Host = "dsc-console.boursorama.fr"
	req.Header.Set("Referer", "https://dsc-console.boursorama.fr/web/modules")
	w := httptest.NewRecorder()
	if !verifySameOriginRequest(w, req) {
		t.Fatalf("same-host Referer must be accepted")
	}

	// Referer from a sibling host must be rejected.
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/modules/upload", nil)
	req2.Host = "dsc-console.boursorama.fr"
	req2.Header.Set("Referer", "https://evil.boursorama.fr/web/modules")
	w2 := httptest.NewRecorder()
	if verifySameOriginRequest(w2, req2) {
		t.Fatalf("cross-host Referer must be rejected")
	}
	if w2.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", w2.Code)
	}
}

// TestVerifySameOriginRequest_NoOriginReferer verifies that non-browser clients
// (which are not CSRF-able) are not rejected when neither header is present.
func TestVerifySameOriginRequest_NoOriginReferer(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/modules/upload", nil)
	req.Host = "dsc-console.boursorama.fr"
	w := httptest.NewRecorder()
	if !verifySameOriginRequest(w, req) {
		t.Fatalf("request without Origin/Referer must be allowed (non-browser client)")
	}
}

func TestVerifySameOriginRequest_DefaultPortNormalized(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/modules/upload", nil)
	req.Host = "dsc-console.boursorama.fr"
	req.Header.Set("Origin", "https://dsc-console.boursorama.fr:443")
	w := httptest.NewRecorder()
	if !verifySameOriginRequest(w, req) {
		t.Fatalf("default port :443 must be treated as the bare host")
	}
}

func TestVerifySameOriginRequest_NonDefaultPortMismatch(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/modules/upload", nil)
	req.Host = "dsc-console.boursorama.fr:8443"
	req.Header.Set("Origin", "https://dsc-console.boursorama.fr")
	w := httptest.NewRecorder()
	if verifySameOriginRequest(w, req) {
		t.Fatalf("non-default port mismatch must be rejected")
	}
}
