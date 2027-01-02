package auth

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// PasswordChangePage is the only page of a session that must choose a new password.
const PasswordChangePage = "/web/password"

// allowedBeforePasswordChange are the only API routes of such a session. The sign-out does not
// go through the middleware.
var allowedBeforePasswordChange = map[string]bool{
	"/api/v1/my":              true,
	"/api/v1/my/password":     true,
	"/api/v1/session/refresh": true,
}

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
				if session.MustChangePassword && !allowedBeforePasswordChange[r.URL.Path] {
					RecordAuthRejection(AuthRejectPasswordChange)
					http.Error(w, "Choose a new password first, on the page "+PasswordChangePage+" of the console", http.StatusForbidden)
					return
				}
				ctx := context.WithValue(r.Context(), "userId", session.Email)
				// The number of the account does not change during the request. Its e-mail can.
				ctx = context.WithValue(ctx, "sessionUserId", session.UserID)
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}

			// 2. Otherwise, the API token.
			auth := r.Header.Get("Authorization")
			if strings.HasPrefix(auth, "Token ") {
				tokenStr := strings.TrimPrefix(auth, "Token ")
				userId, apiErr := store.CheckAPIToken(dbConn, tokenStr)
				if apiErr == nil && userId > 0 {
					// Verify that the user exists and is active
					var isActive sql.NullBool
					var lastLogon sql.NullString
					err := dbConn.QueryRow("SELECT is_active, last_logon_date FROM users WHERE id = ?", userId).Scan(&isActive, &lastLogon)
					if err != nil && !errors.Is(err, sql.ErrNoRows) {
						RecordAuthRejection(AuthRejectUnavailable)
						http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
						return
					}
					if err != nil || !isActive.Bool {
						RecordAuthRejection(AuthRejectInactiveUser)
						http.Error(w, "User not found or inactive", http.StatusUnauthorized)
						return
					}
					// Keep last login date fresh for API-token based sessions, without a write
					// at each request.
					if !store.APITokenUseIsRecent(lastLogon.String) {
						_ = store.TouchLastLogon(dbConn, userId)
					}
					ctx := context.WithValue(r.Context(), "userId", userId)
					r = r.WithContext(ctx)
					next.ServeHTTP(w, r)
					return
				}
				if errors.Is(apiErr, store.ErrAPITokenExpired) {
					RecordAuthRejection(AuthRejectExpiredAPIToken)
					http.Error(w, "Expired API token: create another one on the profile page of its user", http.StatusUnauthorized)
					return
				}
				if apiErr != nil && !errors.Is(apiErr, store.ErrAPITokenInvalid) {
					// The database gave no answer: the token can be a good one.
					RecordAuthRejection(AuthRejectUnavailable)
					http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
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
