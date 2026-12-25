package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func newClientIPRequest(remoteAddr, xff, xri string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/api/v1/login", nil)
	r.RemoteAddr = remoteAddr
	if xff != "" {
		r.Header.Set("X-Forwarded-For", xff)
	}
	if xri != "" {
		r.Header.Set("X-Real-IP", xri)
	}
	return r
}

// TestClientIP_UntrustedPeerIgnoresForwardedHeaders verifies that forwarding
// headers are ignored when the direct peer is NOT a trusted proxy, so an
// attacker cannot use arbitrary header text as the rate-limit key.
func TestClientIP_UntrustedPeerIgnoresForwardedHeaders(t *testing.T) {
	proxies := []string{"192.0.2.10"}
	got := ClientIP(newClientIPRequest("203.0.113.5:12345", "198.51.100.1", "198.51.100.1"), proxies)
	if got != "203.0.113.5" {
		t.Fatalf("expected the direct peer when untrusted, got %q", got)
	}
}

// TestClientIP_SpoofedAppendPrefixDoesNotBypass verifies the append-style
// bypass is closed: with an attacker-chosen prefix followed by the real client
// address (appended by a trusted proxy), the real client address is selected,
// not the attacker's prefix.
func TestClientIP_SpoofedAppendPrefixDoesNotBypass(t *testing.T) {
	proxies := []string{"192.0.2.10"}
	// Attacker sends a spoofed prefix; the trusted proxy appends the real client.
	got := ClientIP(newClientIPRequest("192.0.2.10:443", "198.51.100.1, 203.0.113.5", ""), proxies)
	if got != "203.0.113.5" {
		t.Fatalf("expected the real client (rightmost untrusted), got %q", got)
	}
}

// TestClientIP_TrustedProxyChainWalksRightToLeft verifies that a chain of
// trusted proxies is skipped right-to-left and the first untrusted address is
// returned.
func TestClientIP_TrustedProxyChainWalksRightToLeft(t *testing.T) {
	proxies := []string{"192.0.2.10", "192.0.2.11"}
	// XFF: [client, trusted-proxy-1, trusted-proxy-2]; peer is trusted-proxy-2.
	got := ClientIP(newClientIPRequest("192.0.2.11:443", "198.51.100.7, 192.0.2.10, 192.0.2.11", ""), proxies)
	if got != "198.51.100.7" {
		t.Fatalf("expected the real client after walking past trusted proxies, got %q", got)
	}
}

// TestClientIP_AllEntriesTrustedFallsBackToPeer verifies that when every
// forwarded entry is itself a trusted proxy, the direct peer is used instead of
// arbitrary header text.
func TestClientIP_AllEntriesTrustedFallsBackToPeer(t *testing.T) {
	proxies := []string{"192.0.2.10", "192.0.2.11"}
	got := ClientIP(newClientIPRequest("192.0.2.11:443", "192.0.2.10, 192.0.2.11", ""), proxies)
	if got != "192.0.2.11" {
		t.Fatalf("expected the direct peer when all entries are trusted, got %q", got)
	}
}

// TestClientIP_MalformedForwardedValueFallsBackToPeer verifies that a
// non-IP header value is rejected (never used as the key) and the direct peer
// is used instead.
func TestClientIP_MalformedForwardedValueFallsBackToPeer(t *testing.T) {
	proxies := []string{"192.0.2.10"}
	got := ClientIP(newClientIPRequest("192.0.2.10:443", "<svg/onload=1>", ""), proxies)
	if got != "192.0.2.10" {
		t.Fatalf("expected the direct peer on malformed input, got %q", got)
	}
}

// TestClientIP_MalformedPrefixWithAppendedClientReturnsClient verifies that a
// malformed attacker prefix followed by the real client address appended by a
// trusted proxy resolves to the real client (never the attacker-controlled
// prefix, nor the direct peer if a valid client is present).
func TestClientIP_MalformedPrefixWithAppendedClientReturnsClient(t *testing.T) {
	proxies := []string{"192.0.2.10"}
	got := ClientIP(newClientIPRequest("192.0.2.10:443", "<svg/onload=1>, 203.0.113.5", ""), proxies)
	if got != "203.0.113.5" {
		t.Fatalf("expected the real client (rightmost valid), got %q", got)
	}
}

// TestClientIP_XRealIPValidUsed verifies X-Real-IP is honored only when it is a
// valid IP.
func TestClientIP_XRealIPValidUsed(t *testing.T) {
	proxies := []string{"192.0.2.10"}
	got := ClientIP(newClientIPRequest("192.0.2.10:443", "", "203.0.113.9"), proxies)
	if got != "203.0.113.9" {
		t.Fatalf("expected X-Real-IP value, got %q", got)
	}
}

func TestLoginRateLimiterAllowsUpToMax(t *testing.T) {
	l := NewLoginRateLimiter(3, time.Minute)
	ip := "10.0.0.1"

	if !l.LoginAllowed(ip) {
		t.Fatalf("expected the first attempt to be allowed")
	}

	l.LoginFailed(ip)
	l.LoginFailed(ip)
	if !l.LoginAllowed(ip) {
		t.Fatalf("expected the 3rd attempt to be allowed (limit of 3)")
	}

	l.LoginFailed(ip)
	if l.LoginAllowed(ip) {
		t.Fatalf("expected the IP to be blocked after reaching the limit")
	}
	if got := l.RemainingAttempts(ip); got != 0 {
		t.Fatalf("expected 0 remaining attempts, got %d", got)
	}
}

func TestLoginSucceededClearsFailures(t *testing.T) {
	l := NewLoginRateLimiter(2, time.Minute)
	ip := "10.0.0.2"

	l.LoginFailed(ip)
	l.LoginFailed(ip)
	if l.LoginAllowed(ip) {
		t.Fatalf("expected the IP to be blocked")
	}

	l.LoginSucceeded(ip)
	if !l.LoginAllowed(ip) {
		t.Fatalf("expected the IP to be unblocked after a successful login")
	}
}

func TestLoginRateLimiterWindowExpiry(t *testing.T) {
	l := NewLoginRateLimiter(1, 50*time.Millisecond)
	ip := "10.0.0.3"

	l.LoginFailed(ip)
	if l.LoginAllowed(ip) {
		t.Fatalf("expected the IP to be blocked")
	}

	// Wait for the window to expire.
	time.Sleep(70 * time.Millisecond)
	if !l.LoginAllowed(ip) {
		t.Fatalf("expected the IP to be allowed again after the window expired")
	}
}

func TestLoginRateLimiterIsPerIP(t *testing.T) {
	l := NewLoginRateLimiter(1, time.Minute)
	ip1 := "10.0.0.4"
	ip2 := "10.0.0.5"

	l.LoginFailed(ip1)
	if l.LoginAllowed(ip1) {
		t.Fatalf("expected ip1 to be blocked")
	}
	if !l.LoginAllowed(ip2) {
		t.Fatalf("expected ip2 to be unaffected by ip1")
	}
}
