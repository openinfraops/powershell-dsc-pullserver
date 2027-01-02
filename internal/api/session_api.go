package api

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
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

		// The request middleware already validated the session, but re-checking here
		// yields a precise rejection reason for the log/metric and the audit entry.
		// The role and the active flag come from the database, so a demotion takes
		// effect in the new token.
		session, reason := auth.ResolveSession(r, db, appCfg)
		if reason != "" {
			auth.RecordAuthRejection(reason)
			if reason == auth.AuthRejectInactiveUser {
				_ = store.InsertAudit(db, driver, session.Email, "session.refresh", "session",
					"Refresh refused: user inactive", ip)
			}
			if reason == auth.AuthRejectUnavailable {
				http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
				return
			}
			http.Error(w, "Session expired", http.StatusUnauthorized)
			return
		}

		// Absolute maximum window (auth_time + session_max_hours). A user who is
		// actively working past this must sign in again.
		if _, _, maxExp := auth.SessionTimesOfClaims(session.Claims, appCfg); time.Now().After(maxExp) {
			auth.RecordAuthRejection(auth.AuthRejectMaxExceeded)
			_ = store.InsertAudit(db, driver, session.Email, "session.refresh", "session",
				"Refresh refused: absolute session maximum exceeded", ip)
			http.Error(w, "Session maximum reached; please sign in again", http.StatusUnauthorized)
			return
		}

		token, err := auth.RenewSession(session, appCfg)
		if err != nil {
			internalError(w, r, "session.refresh: sign token", err)
			return
		}
		SetJWTCookie(w, token.Signed, token.Expires)

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"expires_at":             token.Expires.Unix(),
			"session_expires_at":     token.Expires.Unix(),
			"session_max_expires_at": token.MaxExpires.Unix(),
			"session_idle_minutes":   appCfg.WebUI.SessionIdleMinutesValue(),
			"role":                   session.Role,
		})
	}
}
