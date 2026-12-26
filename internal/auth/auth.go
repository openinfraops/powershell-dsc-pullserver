package auth

import (
	"context"
	"database/sql"
	"net/http"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"
)

// JWT Bearer verification middleware
func JwtOrAPITokenAuthMiddleware(dbConn *sql.DB) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// 1. Console session (cookie, else Authorization: Bearer).
			if token, fromCookie := sessionToken(r); token != "" {
				appCfg := config.Current
				if appCfg == nil || ResolveJWTSecret(appCfg) == "" {
					http.Error(w, "Server configuration error: missing shared_secret", http.StatusInternalServerError)
					return
				}
				session, reason := ResolveSession(r, dbConn, appCfg)
				if reason != "" {
					RecordAuthRejection(reason)
					if reason == AuthRejectUnavailable {
						http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
						return
					}
					http.Error(w, "Invalid or expired session", http.StatusUnauthorized)
					return
				}
				// CSRF protection: a state-changing request authenticated via
				// the browser cookie must originate from the same host as the
				// server. This blocks cross-origin forgery from a same-site
				// sibling origin, which SameSite=Lax does not prevent. When the
				// token came from an Authorization header (bearer/API client) the
				// request is not browser-driven and is exempt.
				if fromCookie && isStateChangingMethod(r.Method) && !verifySameOriginRequest(w, r) {
					RecordAuthRejection(AuthRejectCrossOrigin)
					return
				}
				next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), "userId", session.Email)))
				return
			}

			// 2. Otherwise, the API token.
			auth := r.Header.Get("Authorization")
			if strings.HasPrefix(auth, "Token ") {
				tokenStr := strings.TrimPrefix(auth, "Token ")
				userId, apiErr := store.CheckAPIToken(dbConn, tokenStr)
				if apiErr == nil && userId > 0 {
					// Verify that the user exists and is active
					var isActiveBool bool
					err := dbConn.QueryRow("SELECT is_active FROM users WHERE id = ?", userId).Scan(&isActiveBool)
					if err != nil || !isActiveBool {
						RecordAuthRejection(AuthRejectInactiveUser)
						http.Error(w, "User not found or inactive", http.StatusUnauthorized)
						return
					}
					// Keep last login date fresh for API-token based sessions.
					_ = store.TouchLastLogon(dbConn, userId)
					ctx := context.WithValue(r.Context(), "userId", userId)
					r = r.WithContext(ctx)
					next.ServeHTTP(w, r)
					return
				}
				RecordAuthRejection(AuthRejectInvalidAPIToken)
				http.Error(w, "Invalid or expired API token", http.StatusUnauthorized)
				return
			}
			RecordAuthRejection(AuthRejectMissing)
			http.Error(w, "Missing or invalid Authorization header", http.StatusUnauthorized)
			return
		})
	}
}
