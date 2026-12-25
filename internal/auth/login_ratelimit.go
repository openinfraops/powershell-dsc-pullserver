package auth

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// MaxLoginAttempts is the default number of failed login attempts allowed
// within a single window before the client IP is temporarily blocked.
const MaxLoginAttempts = 5

// LoginRateLimitWindow is the default window (duration) during which failed
// attempts are counted. When the number of failures reaches MaxLoginAttempts,
// further attempts are rejected (HTTP 429) until the oldest failure leaves the
// window.
const LoginRateLimitWindow = 15 * time.Minute

// LoginRateLimiter is an in-memory, per-client-IP limiter for failed login
// attempts. It provides brute-force protection for the /api/v1/login endpoint
// without any external dependency.
//
// It is safe for concurrent use.
type LoginRateLimiter struct {
	mu          sync.Mutex
	maxAttempts int
	window      time.Duration
	// failures maps a client IP to the timestamps of its failed attempts
	// that are still inside the window.
	failures map[string][]time.Time
}

// NewLoginRateLimiter creates a limiter that allows up to maxAttempts failed
// attempts per IP within window. Non-positive values fall back to the defaults.
func NewLoginRateLimiter(maxAttempts int, window time.Duration) *LoginRateLimiter {
	if maxAttempts <= 0 {
		maxAttempts = MaxLoginAttempts
	}
	if window <= 0 {
		window = LoginRateLimitWindow
	}
	return &LoginRateLimiter{
		maxAttempts: maxAttempts,
		window:      window,
		failures:    make(map[string][]time.Time),
	}
}

// purgeLocked removes, for a given IP, the failure timestamps that are older
// than the window. Callers must hold l.mu.
func (l *LoginRateLimiter) purgeLocked(ip string, now time.Time) []time.Time {
	stamps := l.failures[ip]
	cutoff := now.Add(-l.window)
	kept := stamps[:0]
	for _, t := range stamps {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(l.failures, ip)
		return nil
	}
	l.failures[ip] = kept
	return kept
}

// LoginAllowed reports whether the given client IP may attempt a login.
// It is false when the IP has accumulated maxAttempts failures inside the
// window. Calling it does not record a failure.
func (l *LoginRateLimiter) LoginAllowed(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	stamps := l.purgeLocked(ip, time.Now())
	return len(stamps) < l.maxAttempts
}

// LoginFailed records a failed login attempt for the given client IP.
func (l *LoginRateLimiter) LoginFailed(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	stamps := l.purgeLocked(ip, now)
	l.failures[ip] = append(stamps, now)
}

// LoginSucceeded clears all recorded failures for the given client IP
// (typically after a successful login).
func (l *LoginRateLimiter) LoginSucceeded(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.failures, ip)
}

// RemainingAttempts returns how many additional failed attempts the IP is
// allowed before being blocked (0 when already blocked at the moment of the
// call).
func (l *LoginRateLimiter) RemainingAttempts(ip string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	stamps := l.purgeLocked(ip, time.Now())
	remaining := l.maxAttempts - len(stamps)
	if remaining < 0 {
		remaining = 0
	}
	return remaining
}

// ClientIP extracts the client IP address from a request, suitable for use as a
// rate-limiting key. It returns a bare IP (without port).
//
// The X-Forwarded-For / X-Real-IP headers are only honored if the direct
// client (RemoteAddr) belongs to the list of trusted proxies (trustedProxies,
// exact addresses or CIDRs). Otherwise, these headers are ignored so that an
// attacker cannot bypass the rate limit by sending a different header on each
// attempt. When the direct peer IS trusted, the client address is resolved by
// walking the forwarding proxy chain from the RIGHT (the closest proxy appended
// the rightmost value), validating each entry as an IP and stopping at the first
// address that is not a trusted proxy. This prevents a bypass where an
// append-style proxy leaves an attacker-chosen prefix intact while appending the
// observed client address at the end.
func ClientIP(r *http.Request, trustedProxies []string) string {
	if r == nil {
		return ""
	}
	peer := peerIP(r.RemoteAddr)
	if !isTrustedProxy(peer, trustedProxies) {
		// Not behind a trusted proxy: never trust client-supplied headers.
		return peer
	}
	if ip := resolveForwardedClient(r, trustedProxies); ip != "" {
		return ip
	}
	// No usable forwarded value (all entries trusted proxies / malformed /
	// absent): fall back to the direct peer rather than arbitrary header text.
	return peer
}

// resolveForwardedClient resolves the real client address from the forwarded
// headers when the direct peer is a trusted proxy. It returns "" when no
// trusted value can be determined.
func resolveForwardedClient(r *http.Request, trusted []string) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		parts := strings.Split(xff, ",")
		// Walk the chain from the RIGHT (closest trusted proxy first) toward the
		// leftmost (nearest the actual client). Each appended entry is the
		// address observed by the proxy immediately to its right.
		for i := len(parts) - 1; i >= 0; i-- {
			entry := strings.TrimSpace(parts[i])
			if entry == "" {
				continue
			}
			// Reject malformed / arbitrary text instead of using it as a key.
			if net.ParseIP(entry) == nil {
				return ""
			}
			if isTrustedProxy(entry, trusted) {
				// This hop is itself a trusted proxy; keep walking left.
				continue
			}
			return entry
		}
		// Every entry is a trusted proxy: cannot determine the real client.
		return ""
	}
	// X-Real-IP is a single authoritative value set by the trusted proxy; use it
	// only if it is a valid IP.
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if net.ParseIP(xri) != nil {
			return xri
		}
	}
	return ""
}

// peerIP extracts the raw IP address (without port) from RemoteAddr.
func peerIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

// isTrustedProxy reports whether ip matches one of the trusted entries (an
// exact IP address or a CIDR network).
func isTrustedProxy(ip string, trusted []string) bool {
	if ip == "" || len(trusted) == 0 {
		return false
	}
	for _, t := range trusted {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		if strings.Contains(t, "/") {
			_, ipnet, err := net.ParseCIDR(t)
			if err != nil {
				continue
			}
			if parsed := net.ParseIP(ip); parsed != nil && ipnet.Contains(parsed) {
				return true
			}
			continue
		}
		if strings.EqualFold(ip, t) {
			return true
		}
	}
	return false
}
