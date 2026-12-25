package auth

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
)

// ParseCookieJWT re-validates the jwt_token cookie (signature, expiry and SAML
// revocation) and returns its claims. It is the shared read-path for /api/v1/my
// and the session-refresh endpoint. It does NOT check the active-user flag (the
// request-middleware already does; a refresh handler may want the subject even
// for an inactive user to record an accurate audit entry). On refusal it returns
// (nil, reason) with reason one of the AuthReject* values.
func ParseCookieJWT(r *http.Request, appCfg *config.AppConfig) (jwt.MapClaims, string) {
	cookie, err := r.Cookie("jwt_token")
	if err != nil || cookie.Value == "" {
		return nil, AuthRejectMissing
	}
	secretValue := ResolveJWTSecret(appCfg)
	if secretValue == "" {
		return nil, AuthRejectInvalidSig
	}
	token, err := jwt.Parse(cookie.Value, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return []byte(secretValue), nil
	})
	if err != nil || !token.Valid {
		// Distinguish expiry (a normal, expected refusal) from a bad signature.
		if err != nil && isExpiredError(err) {
			return nil, AuthRejectExpired
		}
		return nil, AuthRejectInvalidSig
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, AuthRejectInvalidSig
	}
	if SamlIssuedSessionRevoked(claims) {
		return nil, AuthRejectSamlRevoked
	}
	sub, _ := claims["sub"].(string)
	if sub == "" {
		return nil, AuthRejectInvalidSig
	}
	return claims, ""
}

// isExpiredError reports whether a jwt.Parse error is an expiry (or "not yet
// valid") error rather than a signature/format error. golang-jwt v5 wraps the
// expiry in a sentinel that errors.Is matches.
func isExpiredError(err error) bool {
	return errors.Is(err, jwt.ErrTokenExpired)
}

// SessionExpiry returns the expiry of a console token issued at now for a session
// started at authTime: the idle window, never beyond the absolute maximum.
func SessionExpiry(now, authTime time.Time, appCfg *config.AppConfig) time.Time {
	exp := now.Add(time.Duration(appCfg.WebUI.SessionIdleMinutesValue()) * time.Minute)
	if maxExp := authTime.Add(time.Duration(appCfg.WebUI.SessionMaxHoursValue()) * time.Hour); exp.After(maxExp) {
		return maxExp
	}
	return exp
}

// SessionTimesOfClaims returns the exp and auth_time (the absolute session
// start, set at login) of a validated token, plus the absolute maximum expiry
// (auth_time + session_max_hours). A token issued before this release has no
// auth_time claim: the absolute window is anchored at now, so the maximum still
// applies from the first check after the upgrade.
func SessionTimesOfClaims(claims jwt.MapClaims, appCfg *config.AppConfig) (exp, authTime, maxExp time.Time) {
	now := time.Now()
	exp = now
	if v, ok := claims["exp"].(float64); ok {
		exp = time.Unix(int64(v), 0)
	}
	authTime = now
	if v, ok := claims["auth_time"].(float64); ok {
		authTime = time.Unix(int64(v), 0)
	}
	maxExp = authTime.Add(time.Duration(appCfg.WebUI.SessionMaxHoursValue()) * time.Hour)
	return
}
