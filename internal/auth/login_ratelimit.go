package auth

import (
	"crypto/sha256"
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
// It is safe for concurrent use. An attempt must be opened with Begin before the
// password is checked, so that simultaneous requests cannot all pass the limit
// before the first failure is recorded.
type LoginRateLimiter struct {
	mu          sync.Mutex
	settled     *sync.Cond // signalled when an attempt ends
	maxAttempts int
	window      time.Duration
	// failures maps a client IP to its failed attempts that are still inside the
	// window.
	failures map[string][]loginFailure
	// inFlight counts, per client IP, the attempts begun and not yet settled.
	inFlight map[string]int
}

// loginFailure is one failed attempt. The account is kept as a digest: the name
// is caller-supplied text of any length.
type loginFailure struct {
	at      time.Time
	account [sha256.Size]byte
}

// LoginAttempt is one attempt opened by Begin. It ends with Failed,
// Succeeded, or Release when no verdict was reached. Only the first of these calls
// counts, so Release can be deferred.
type LoginAttempt struct {
	limiter *LoginRateLimiter
	ip      string
	account [sha256.Size]byte
	once    sync.Once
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
	l := &LoginRateLimiter{
		maxAttempts: maxAttempts,
		window:      window,
		failures:    make(map[string][]loginFailure),
		inFlight:    make(map[string]int),
	}
	l.settled = sync.NewCond(&l.mu)
	return l
}

// accountDigest identifies an account name regardless of case and outer spaces.
func accountDigest(account string) [sha256.Size]byte {
	return sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(account))))
}

// keepLocked keeps, for a given IP, only the failures that satisfy keep. Callers
// must hold l.mu.
func (l *LoginRateLimiter) keepLocked(ip string, keep func(loginFailure) bool) int {
	kept := l.failures[ip][:0]
	for _, f := range l.failures[ip] {
		if keep(f) {
			kept = append(kept, f)
		}
	}
	if len(kept) == 0 {
		delete(l.failures, ip)
		return 0
	}
	l.failures[ip] = kept
	return len(kept)
}

// countLocked drops the failures older than the window and returns how many are
// left for the IP. Callers must hold l.mu.
func (l *LoginRateLimiter) countLocked(ip string) int {
	cutoff := time.Now().Add(-l.window)
	return l.keepLocked(ip, func(f loginFailure) bool { return f.at.After(cutoff) })
}

// LoginAllowed reports whether the given client IP may attempt a login.
// It is false when the IP has accumulated maxAttempts failures inside the
// window. It reserves nothing: use Begin before checking a password.
func (l *LoginRateLimiter) LoginAllowed(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.countLocked(ip) < l.maxAttempts
}

// Begin opens a login attempt, or returns nil when the IP is blocked. The
// attempts being checked count against the limit: when they could reach it, Begin
// waits for one of them to end rather than refusing a user who may be entitled to
// sign in (several people can share one address).
func (l *LoginRateLimiter) Begin(ip, account string) *LoginAttempt {
	l.mu.Lock()
	defer l.mu.Unlock()
	for {
		failed := l.countLocked(ip)
		if failed >= l.maxAttempts {
			return nil
		}
		if failed+l.inFlight[ip] < l.maxAttempts {
			l.inFlight[ip]++
			return &LoginAttempt{limiter: l, ip: ip, account: accountDigest(account)}
		}
		l.settled.Wait()
	}
}

// settle ends the attempt once, applying record under the limiter's lock.
func (a *LoginAttempt) settle(record func(l *LoginRateLimiter)) {
	a.once.Do(func() {
		l := a.limiter
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.inFlight[a.ip]--; l.inFlight[a.ip] <= 0 {
			delete(l.inFlight, a.ip)
		}
		record(l)
		l.settled.Broadcast()
	})
}

// Failed records the attempt as a failure of its client IP.
func (a *LoginAttempt) Failed() {
	a.settle(func(l *LoginRateLimiter) {
		l.failures[a.ip] = append(l.failures[a.ip], loginFailure{at: time.Now(), account: a.account})
	})
}

// Succeeded clears the failures this client IP recorded for the same account. The
// failures on other accounts stay: signing in with one's own account must not give
// new attempts against somebody else's.
func (a *LoginAttempt) Succeeded() {
	a.settle(func(l *LoginRateLimiter) {
		l.keepLocked(a.ip, func(f loginFailure) bool { return f.account != a.account })
	})
}

// Release ends an attempt that reached no verdict (internal error).
func (a *LoginAttempt) Release() {
	a.settle(func(*LoginRateLimiter) {})
}

// RemainingAttempts returns how many additional failed attempts the IP is
// allowed before being blocked (0 when already blocked at the moment of the
// call).
func (l *LoginRateLimiter) RemainingAttempts(ip string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return max(0, l.maxAttempts-l.countLocked(ip))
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
