package api

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"
)

// SessionRefreshHandler implements POST /api/v1/session/refresh (item 7).
//
// A console session is normally renewed only on user activity (the client
// throttles renewal to once per 5 minutes) so a forgotten tab is not kept alive
// for ever. This endpoint:
//   - refuses a request that authenticates via an Authorization header (API
//     clients keep their own token; there is no browser session to renew);
//   - re-reads the current role and the active flag from the database, so a
//     demotion takes effect at the next renewal;
//   - keeps the absolute session start (auth_time set at login) and issues a new
//     token with a fresh idle window (session_idle_minutes);
//   - refuses (401) once the absolute maximum (session_max_hours) is exceeded or
//     the user is inactive, and audits those refusals (session.refresh).
func SessionRefreshHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// API clients keep their own token; do not refresh a browser session for
		// them (they would otherwise silently gain a longer-lived cookie).
		if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			auth.RecordAuthRejection(auth.AuthRejectAPIClient)
			http.Error(w, "Session refresh is available to browser sessions only", http.StatusUnauthorized)
			return
		}

		// Defense-in-depth CSRF: the refresh route is registered behind the JWT
		// middleware (which enforces same-origin for cookie-authenticated state-
		// changing requests), but re-checking here keeps the refresh protected if
		// it is ever called directly.
		if !auth.VerifySameOrigin(w, r) {
			auth.RecordAuthRejection(auth.AuthRejectCrossOrigin)
			return
		}

		appCfg := config.Current
		if appCfg == nil {
			http.Error(w, "Server configuration error", http.StatusInternalServerError)
			return
		}
		driver := appCfg.Database.Driver
		ip := auth.ClientIP(r, appCfg.WebUI.TrustedProxies)

		// Parse + validate the cookie token (signature, expiry, SAML revocation).
		// The request middleware already did this, but re-checking here yields a
		// precise rejection reason for the log/metric and the audit entry.
		claims, reason := auth.ParseCookieJWT(r, appCfg)
		if reason != "" {
			auth.RecordAuthRejection(reason)
			http.Error(w, "Session expired", http.StatusUnauthorized)
			return
		}
		sub, _ := claims["sub"].(string)

		// Active-user check (defense in depth; the middleware also does this).
		if !store.IsUserActive(db, sub) {
			auth.RecordAuthRejection(auth.AuthRejectInactiveUser)
			_ = store.InsertAudit(db, driver, sub, "session.refresh", "session",
				"Refresh refused: user inactive", ip)
			http.Error(w, "Session expired", http.StatusUnauthorized)
			return
		}

		// Absolute maximum window (auth_time + session_max_hours). A user who is
		// actively working past this must sign in again.
		_, authTime, maxExp := auth.SessionTimesOfClaims(claims, appCfg)
		now := time.Now()
		if now.After(maxExp) {
			auth.RecordAuthRejection(auth.AuthRejectMaxExceeded)
			_ = store.InsertAudit(db, driver, sub, "session.refresh", "session",
				"Refresh refused: absolute session maximum exceeded", ip)
			http.Error(w, "Session maximum reached; please sign in again", http.StatusUnauthorized)
			return
		}

		// Re-read the current role so a demotion takes effect at the next renewal.
		_, role, err := store.GetUserRole(db, sub)
		if err != nil {
			internalError(w, r, "session.refresh: read role", err)
			return
		}

		// Issue a new token keeping the absolute start (auth_time), with a fresh
		// idle window and the current role. Preserve the SAML markers so a
		// SAML-derived session stays revocable at runtime.
		idleMin := appCfg.WebUI.SessionIdleMinutesValue()
		newExp := auth.SessionExpiry(now, authTime, appCfg)
		newClaims := jwt.MapClaims{
			"sub":       sub,
			"exp":       newExp.Unix(),
			"role":      role,
			"auth_time": authTime.Unix(),
			"iat":       now.Unix(),
		}
		if src, ok := claims["src"]; ok {
			newClaims["src"] = src
		}
		if iss, ok := claims["saml_issuer"]; ok {
			newClaims["saml_issuer"] = iss
		}
		secret := []byte(auth.ResolveJWTSecret(appCfg))
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, newClaims)
		signed, err := token.SignedString(secret)
		if err != nil {
			http.Error(w, "Token error", http.StatusInternalServerError)
			return
		}
		SetJWTCookie(w, signed, newExp)

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"expires_at":             newExp.Unix(),
			"session_expires_at":     newExp.Unix(),
			"session_max_expires_at": maxExp.Unix(),
			"session_idle_minutes":   idleMin,
			"role":                   role,
		})
	}
}
