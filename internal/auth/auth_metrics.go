package auth

import (
	"log/slog"
	"sync"
	"time"
)

// Auth rejection reasons that an administrator can see in the log and in the
// auth_rejections_total{reason} metric. They deliberately do not carry a token
// or the full user name: the login audit already records the actor when it
// matters, and a token must never be echoed.
const (
	AuthRejectMissing         = "missing"
	AuthRejectExpired         = "expired"
	AuthRejectInvalidSig      = "invalid_signature"
	AuthRejectInactiveUser    = "inactive_user"
	AuthRejectSamlRevoked     = "saml_revoked"
	AuthRejectMaxExceeded     = "max_exceeded"
	AuthRejectAPIClient       = "api_client_refused"
	AuthRejectCrossOrigin     = "cross_origin"
	AuthRejectInvalidAPIToken = "invalid_api_token"
	AuthRejectSessionEnded    = "session_ended"
	AuthRejectExpiredAPIToken = "expired_api_token"
	AuthRejectPasswordChange  = "password_change_required"
	AuthRejectUnavailable     = "database_error"
)

// authRejectCounters is a mutex-protected map of reason -> cumulative count.
type authRejectCounters struct {
	mu      sync.Mutex
	counts  map[string]uint64
	lastLog map[string]time.Time
}

var rejections = &authRejectCounters{
	counts:  make(map[string]uint64),
	lastLog: make(map[string]time.Time),
}

// rejectLogThrottle is the minimum interval between two slog lines for the same
// reason. An expired tab that keeps polling every few seconds would otherwise
// flood the log; the counter metric still increments on every refusal.
const rejectLogThrottle = 30 * time.Second

// RecordAuthRejection increments the auth_rejections_total{reason} counter and
// logs the refusal. The log line is rate-limited per reason so a polling client
// with an expired token cannot flood it; the metric is always incremented.
func RecordAuthRejection(reason string) {
	if reason == "" {
		reason = AuthRejectMissing
	}
	rejections.mu.Lock()
	rejections.counts[reason]++
	now := time.Now()
	logIt := now.Sub(rejections.lastLog[reason]) >= rejectLogThrottle
	if logIt {
		rejections.lastLog[reason] = now
	}
	rejections.mu.Unlock()
	if logIt {
		slog.Info("auth rejection", "reason", reason)
	}
}

// AuthRejectionCount returns the cumulative rejection count for a reason.
func AuthRejectionCount(reason string) uint64 {
	rejections.mu.Lock()
	defer rejections.mu.Unlock()
	return rejections.counts[reason]
}

// AuthRejectionCounts returns a snapshot of the per-reason rejection counts.
func AuthRejectionCounts() map[string]uint64 {
	rejections.mu.Lock()
	defer rejections.mu.Unlock()
	out := make(map[string]uint64, len(rejections.counts))
	for k, v := range rejections.counts {
		out[k] = v
	}
	return out
}
