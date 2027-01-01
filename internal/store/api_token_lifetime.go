package store

import (
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"time"
)

// HighestAPITokenMaxDays is the longest lifetime that an administrator can allow. No token is
// without an end, not even the one of a service account (#75).
const HighestAPITokenMaxDays = 365

// apiTokenDelays returns how long before its end a token is announced, a first time then as
// urgent: 30 and 7 days, or less for a short token, a third and a tenth of its lifetime. Its
// owner chose a short life, so it must not be announced at its creation. token_notice.js has
// the same rule.
func apiTokenDelays(t OpenAPIToken) (soon, urgent time.Duration) {
	const day = 24 * time.Hour
	soon, urgent = 30*day, 7*day
	if created, ok := parseDBTimeString(t.CreatedAt); ok {
		lifetime := t.ExpiresAt.Sub(created)
		soon, urgent = min(soon, lifetime/3), min(urgent, lifetime/10)
	}
	return soon, urgent
}

// apiTokenUsePeriod limits the writes: the last use of a token is stored once per period, and
// not at each request.
const apiTokenUsePeriod = time.Hour

// ErrAPITokenExpired means that the token was valid, and is past its end.
var ErrAPITokenExpired = errors.New("expired API token")

// APITokenSettings is what an administrator chooses for the API tokens.
type APITokenSettings struct {
	APITokenMaxDays int `json:"api_token_max_days"`
}

// Validate refuses a token without an end.
func (s APITokenSettings) Validate() error {
	if s.APITokenMaxDays < 1 || s.APITokenMaxDays > HighestAPITokenMaxDays {
		return fmt.Errorf("api_token_max_days must be between 1 and %d", HighestAPITokenMaxDays)
	}
	return nil
}

// APITokenEnd returns the end of a token created now.
func APITokenEnd(days int) time.Time {
	return time.Now().UTC().Truncate(time.Second).AddDate(0, 0, days)
}

// APITokenUseIsRecent tells whether a stored use of an API token is recent enough not to be
// written again.
func APITokenUseIsRecent(stored string) bool {
	t, ok := parseDBTimeString(stored)
	return ok && time.Since(t) < apiTokenUsePeriod
}

// recordAPITokenUse stores the last use of a token, at most once per period. An expired token
// counts too: it shows that something still uses it. A failure does not refuse the request.
func recordAPITokenUse(db *sql.DB, tokenID int64, lastUsed string) {
	if APITokenUseIsRecent(lastUsed) {
		return
	}
	if _, err := db.Exec(`UPDATE user_api_tokens SET last_used_at = ? WHERE id = ?`, NowValue(currentDriver()), tokenID); err != nil {
		slog.Warn("record the use of an API token", "token_id", tokenID, "error", err)
	}
}

// apiTokenExpired compares in Go: the dates of the two engines do not compare the same way. A
// token without a readable end is refused.
func apiTokenExpired(expiresAt string, now time.Time) bool {
	end, ok := parseDBTimeString(expiresAt)
	return !ok || !now.Before(end)
}

// OpenAPIToken is a token that nobody revoked, of an active account. It can be expired.
type OpenAPIToken struct {
	ID        int64      `json:"id"`
	UserID    int64      `json:"user_id"`
	Owner     string     `json:"owner"`
	Label     string     `json:"label"`
	CreatedAt string     `json:"created_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	LastUsed  *time.Time `json:"last_used_at"`
	Expired   bool       `json:"expired"`
}

// DaysLeft returns the full days before the end, negative after it.
func (t OpenAPIToken) DaysLeft(now time.Time) int {
	return int(math.Floor(t.ExpiresAt.Sub(now).Hours() / 24))
}

// StillUsed tells whether an expired token was presented in the last day.
func (t OpenAPIToken) StillUsed(now time.Time) bool {
	return t.Expired && t.LastUsed != nil && !t.LastUsed.Before(t.ExpiresAt) && now.Sub(*t.LastUsed) < 24*time.Hour
}

// ListOpenAPITokens returns the tokens that are not revoked, the first to end first.
func ListOpenAPITokens(db *sql.DB) ([]OpenAPIToken, error) {
	rows, err := db.Query(`SELECT t.id, t.user_id, u.email, COALESCE(t.label, ''), t.created_at, t.expires_at, t.last_used_at
		FROM user_api_tokens t INNER JOIN users u ON u.id = t.user_id
		WHERE t.is_active = 1 AND t.revoked_at IS NULL AND u.is_active = 1
		ORDER BY t.expires_at, t.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := time.Now()
	tokens := []OpenAPIToken{}
	for rows.Next() {
		var t OpenAPIToken
		var created, expires, used sql.NullString
		if err := rows.Scan(&t.ID, &t.UserID, &t.Owner, &t.Label, &created, &expires, &used); err != nil {
			return nil, err
		}
		t.CreatedAt, t.Expired = created.String, apiTokenExpired(expires.String, now)
		t.ExpiresAt, _ = parseDBTimeString(expires.String)
		if last, ok := parseDBTimeString(used.String); ok {
			t.LastUsed = &last
		}
		tokens = append(tokens, t)
	}
	return tokens, rows.Err()
}

// APITokenCounts are the numbers of the monitoring. They name nobody.
type APITokenCounts struct {
	Active         int
	ExpiringSoon   int
	ExpiringUrgent int // also in ExpiringSoon
	ExpiredInUse   int
	NextExpiryDays int // full days left of the first active token to end, 0 without any
}

// CountAPITokens counts the tokens for the monitoring.
func CountAPITokens(tokens []OpenAPIToken, now time.Time) (c APITokenCounts) {
	for _, t := range tokens {
		if t.Expired {
			if t.StillUsed(now) {
				c.ExpiredInUse++
			}
			continue
		}
		days := t.DaysLeft(now)
		if c.Active == 0 || days < c.NextExpiryDays {
			c.NextExpiryDays = days
		}
		c.Active++
		soon, urgent := apiTokenDelays(t)
		if left := t.ExpiresAt.Sub(now); left < urgent {
			c.ExpiringSoon++
			c.ExpiringUrgent++
		} else if left < soon {
			c.ExpiringSoon++
		}
	}
	return c
}

// NotifyAPITokens tells the administrators which tokens end soon, and which expired ones are
// still used. Each step is announced once: an acknowledged notification does not come back.
func NotifyAPITokens(db *sql.DB, driver string) (string, error) {
	tokens, err := ListOpenAPITokens(db)
	if err != nil {
		return "", err
	}
	now, sent := time.Now().UTC(), 0
	for _, t := range tokens {
		action, severity, text := apiTokenNotice(t, now)
		if action == "" {
			continue
		}
		target := fmt.Sprintf("API token #%d", t.ID)
		details := fmt.Sprintf("The token %q of %s %s", t.Label, t.Owner, text)
		var known int
		if err := db.QueryRow(`SELECT COUNT(*) FROM security_notifications WHERE fingerprint = ?`, securityNotificationFingerprint(action, target, details)).Scan(&known); err != nil {
			return "", err
		}
		if known > 0 {
			continue
		}
		if err := InsertOrBumpSecurityNotification(db, driver, action, target, t.Owner, severity, details, now); err != nil {
			return "", err
		}
		sent++
	}
	c := CountAPITokens(tokens, now)
	return fmt.Sprintf("%d active token(s), %d end(s) soon, %d expired and still used, %d new notification(s)",
		c.Active, c.ExpiringSoon, c.ExpiredInUse, sent), nil
}

func apiTokenNotice(t OpenAPIToken, now time.Time) (action, severity, text string) {
	end := t.ExpiresAt.Format("2006-01-02")
	soon, urgent := apiTokenDelays(t)
	switch left := t.ExpiresAt.Sub(now); {
	case t.StillUsed(now):
		return "api_token.expired_in_use", "high", "ended on " + end + " and is still used: create another one where it is needed"
	case t.Expired:
		return "", "", ""
	case left < urgent:
		return "api_token.expires_now", "high", "ends very soon, on " + end + ": create another one now, then revoke it"
	case left < soon:
		return "api_token.expires_soon", "medium", "ends on " + end + ": create another one, then revoke it"
	}
	return "", "", ""
}
