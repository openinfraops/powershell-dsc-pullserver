package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/golang-jwt/jwt/v5"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"
)

// JWT Bearer verification middleware
func JwtOrAPITokenAuthMiddleware(dbConn *sql.DB) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Always set auth
			auth := r.Header.Get("Authorization")

			// 1. Try to read the JWT from the cookie
			var tokenStr string
			fromCookie := false
			if cookie, err := r.Cookie("jwt_token"); err == nil {
				tokenStr = cookie.Value
				fromCookie = true
			} else if strings.HasPrefix(auth, "Bearer ") {
				// 2. Otherwise, fall back to the Authorization header (API, compatibility)
				tokenStr = strings.TrimPrefix(auth, "Bearer ")
			}

			if tokenStr != "" {
				appCfg, err := config.LoadAppConfig("config.json")
				if err != nil {
					http.Error(w, "Server configuration error: unable to load config", http.StatusInternalServerError)
					return
				}
				secretValue := ResolveJWTSecret(appCfg)
				if secretValue == "" {
					http.Error(w, "Server configuration error: missing shared_secret", http.StatusInternalServerError)
					return
				}
				secret := []byte(secretValue)
				jwtToken, err := jwt.Parse(tokenStr, func(token *jwt.Token) (interface{}, error) {
					if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
						return nil, fmt.Errorf("Unexpected signing method")
					}
					return secret, nil
				})
				if err == nil && jwtToken.Valid {
					if claims, ok := jwtToken.Claims.(jwt.MapClaims); ok {
						// Revoke a SAML-derived session when SAML was disabled at
						// runtime or its IdP trust was rotated.
						if SamlIssuedSessionRevoked(claims) {
							RecordAuthRejection(AuthRejectSamlRevoked)
							http.Error(w, "SAML session revoked", http.StatusUnauthorized)
							return
						}
						if sub, ok := claims["sub"].(string); ok {
							// Reject a deactivated user: disabling an account must
							// revoke access granted by an already-issued JWT rather
							// than let it stay valid until expiry (GHSA-5x62).
							if !store.IsUserActive(dbConn, sub) {
								RecordAuthRejection(AuthRejectInactiveUser)
								http.Error(w, "User not found or inactive", http.StatusUnauthorized)
								return
							}
							ctx := context.WithValue(r.Context(), "userId", sub)
							r = r.WithContext(ctx)
						}
					}
					// CSRF protection: a state-changing request authenticated via
					// the browser cookie must originate from the same host as the
					// server. This blocks cross-origin forgery from a same-site
					// sibling origin, which SameSite=Lax does not prevent. When the
					// token came from an Authorization header (bearer/API client) the
					// request is not browser-driven and is exempt.
					if fromCookie && isStateChangingMethod(r.Method) {
						if !verifySameOriginRequest(w, r) {
							RecordAuthRejection(AuthRejectCrossOrigin)
							return
						}
					}
					next.ServeHTTP(w, r)
					return
				}
				reason := AuthRejectInvalidSig
				if err != nil && errors.Is(err, jwt.ErrTokenExpired) {
					reason = AuthRejectExpired
				}
				RecordAuthRejection(reason)
				http.Error(w, "Invalid or expired token", http.StatusUnauthorized)
				return
			}

			// If it is not Bearer, try the API token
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
