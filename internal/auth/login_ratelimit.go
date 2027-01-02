package auth

import (
	"crypto/sha256"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// MaxLoginAttempts is the number of failed login attempts one client address may
// make on one account within the window.
const MaxLoginAttempts = 5

// MaxLoginAttemptsPerIP is the number of failed login attempts one client address
// may make in all within the window. It is higher because several people can share
// an address: the typing errors of some must not lock the others out.
const MaxLoginAttemptsPerIP = 20

// LoginRateLimitWindow is the default window (duration) during which failed
// attempts are counted. Once a limit is reached, further attempts are rejected
// (HTTP 429) until the oldest failure leaves the window.
const LoginRateLimitWindow = 15 * time.Minute

// LoginRateLimiter is an in-memory limiter for failed login attempts, per client
// address and per account tried from it. An IPv6 client is counted by its /64
// network, where it can take any address. It provides brute-force protection for the /api/v1/login endpoint
// without any external dependency.
//
// It is safe for concurrent use. An attempt must be opened with Begin before the
// password is checked, so that simultaneous requests cannot all pass the limit
// before the first failure is recorded.
type LoginRateLimiter struct {
	mu          sync.Mutex
	settled     *sync.Cond // signalled when an attempt ends
	maxAttempts int        // per client and account
	maxPerIP    int        // per client, all accounts
	window      time.Duration
	// failures maps a client to its failed attempts that are still inside the
	// window.
	failures map[string][]loginFailure
	// inFlight lists, per client, the attempts begun and not yet settled.
	inFlight map[string][]*LoginAttempt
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
	client  string
	account [sha256.Size]byte
	once    sync.Once
}

// NewLoginRateLimiter creates a limiter that allows, within window, up to
// maxAttempts failed attempts per client and account and maxPerIP per client.
// Non-positive values fall back to the defaults.
func NewLoginRateLimiter(maxAttempts, maxPerIP int, window time.Duration) *LoginRateLimiter {
	if maxAttempts <= 0 {
		maxAttempts = MaxLoginAttempts
	}
	if maxPerIP <= 0 {
		maxPerIP = MaxLoginAttemptsPerIP
	}
	if window <= 0 {
		window = LoginRateLimitWindow
	}
	l := &LoginRateLimiter{
		maxAttempts: maxAttempts,
		maxPerIP:    maxPerIP,
		window:      window,
		failures:    make(map[string][]loginFailure),
		inFlight:    make(map[string][]*LoginAttempt),
	}
	l.settled = sync.NewCond(&l.mu)
	return l
}

// SetLimits applies the limits that an administrator chose (#74). The failures already counted
// stay. Values that are not positive change nothing.
func (l *LoginRateLimiter) SetLimits(maxAttempts, maxPerIP int, window time.Duration) {
	if maxAttempts <= 0 || maxPerIP <= 0 || window <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.maxAttempts == maxAttempts && l.maxPerIP == maxPerIP && l.window == window {
		return
	}
	l.maxAttempts, l.maxPerIP, l.window = maxAttempts, maxPerIP, window
	l.settled.Broadcast() // an attempt that waits may be allowed now
}

// Limits returns the attempts allowed on one account, and the window.
func (l *LoginRateLimiter) Limits() (maxAttempts int, window time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.maxAttempts, l.window
}

// limiterClient returns the key a client address is counted under: the address, or
// its /64 network for IPv6.
func limiterClient(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is4() {
		return addr.String()
	}
	return netip.PrefixFrom(addr, 64).Masked().String()
}

// accountDigest identifies an account name regardless of case and outer spaces.
func accountDigest(account string) [sha256.Size]byte {
	return sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(account))))
}

// keepLocked keeps, for a given client, only the failures that satisfy keep.
// Callers must hold l.mu.
func (l *LoginRateLimiter) keepLocked(client string, keep func(loginFailure) bool) {
	kept := l.failures[client][:0]
	for _, f := range l.failures[client] {
		if keep(f) {
			kept = append(kept, f)
		}
	}
	if len(kept) == 0 {
		delete(l.failures, client)
		return
	}
	l.failures[client] = kept
}

// countLocked drops the failures older than the window and returns how many are
// left for the client: in all, and on the account. Callers must hold l.mu.
func (l *LoginRateLimiter) countLocked(client string, account [sha256.Size]byte) (all, onAccount int) {
	cutoff := time.Now().Add(-l.window)
	l.keepLocked(client, func(f loginFailure) bool { return f.at.After(cutoff) })
	for _, f := range l.failures[client] {
		if f.account == account {
			onAccount++
		}
	}
	return len(l.failures[client]), onAccount
}

// LoginAllowed reports whether the given client IP may still attempt a login on
// some account. It lets a blocked client be refused before its request is read. It
// reserves nothing: use Begin before checking a password.
func (l *LoginRateLimiter) LoginAllowed(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	all, _ := l.countLocked(limiterClient(ip), [sha256.Size]byte{})
	return all < l.maxPerIP
}

// Begin opens a login attempt, or returns nil when the client is blocked, for this
// account or for all. The attempts being checked count against the limits: when
// they could reach one, Begin waits for one of them to end rather than refusing a
// user who may be entitled to sign in.
func (l *LoginRateLimiter) Begin(ip, account string) *LoginAttempt {
	a := &LoginAttempt{limiter: l, client: limiterClient(ip), account: accountDigest(account)}
	l.mu.Lock()
	defer l.mu.Unlock()
	for {
		all, onAccount := l.countLocked(a.client, a.account)
		if all >= l.maxPerIP || onAccount >= l.maxAttempts {
			return nil
		}
		for _, other := range l.inFlight[a.client] {
			all++
			if other.account == a.account {
				onAccount++
			}
		}
		if all < l.maxPerIP && onAccount < l.maxAttempts {
			l.inFlight[a.client] = append(l.inFlight[a.client], a)
			return a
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
		left := slices.DeleteFunc(l.inFlight[a.client], func(o *LoginAttempt) bool { return o == a })
		if l.inFlight[a.client] = left; len(left) == 0 {
			delete(l.inFlight, a.client)
		}
		record(l)
		l.settled.Broadcast()
	})
}

// Failed records the attempt as a failure.
func (a *LoginAttempt) Failed() {
	a.settle(func(l *LoginRateLimiter) {
		l.failures[a.client] = append(l.failures[a.client], loginFailure{at: time.Now(), account: a.account})
	})
}

// Succeeded clears the failures this client recorded for the same account. The
// failures on other accounts stay: signing in with one's own account must not give
// new attempts against somebody else's.
func (a *LoginAttempt) Succeeded() {
	a.settle(func(l *LoginRateLimiter) {
		l.keepLocked(a.client, func(f loginFailure) bool { return f.account != a.account })
	})
}

// Release ends an attempt that reached no verdict (internal error).
func (a *LoginAttempt) Release() {
	a.settle(func(*LoginRateLimiter) {})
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
	// A proxy can add its own line instead of completing the one of the client: all the lines
	// are one list, in their order (RFC 9110, 5.3).
	if xff := strings.TrimSpace(strings.Join(r.Header.Values("X-Forwarded-For"), ",")); xff != "" {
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
