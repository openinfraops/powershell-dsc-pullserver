package handlers

import (
	"context"
	"fmt"
	"github.com/golang-jwt/jwt/v5"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
	"net/http"
	"strings"
)

// WebJWTAuthMiddleware protects the web routes by checking the 'token' (JWT) cookie
func WebJWTAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var tokenStr string
		// 1. Looks for the Authorization Bearer header
		authHeader := r.Header.Get("Authorization")
		if strings.HasPrefix(authHeader, "Bearer ") {
			tokenStr = strings.TrimPrefix(authHeader, "Bearer ")
		} else {
			// 2. Otherwise, looks for the 'jwt_token' cookie
			cookie, err := r.Cookie("jwt_token")
			if err == nil {
				tokenStr = cookie.Value
			} else {
				fmt.Printf("[WebJWTAuthMiddleware] Pas de cookie 'jwt_token'\n")
			}
		}
		if tokenStr == "" {
			// Redirects to login if no token
			http.Redirect(w, r, "/web/login", http.StatusFound)
			return
		}
		// 3. Validates the JWT and extracts the claims
		appCfg := global.AppConfig
		if appCfg == nil {
			http.Error(w, "Server configuration error: unable to load config", http.StatusInternalServerError)
			return
		}
		secretValue := auth.ResolveJWTSecret(appCfg)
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
		if err != nil || !jwtToken.Valid {
			http.Redirect(w, r, "/web/login", http.StatusFound)
			return
		}
		// Reject a deactivated user: disabling an account must revoke access
		// granted by an already-issued JWT on web routes too (GHSA-5x62).
		if claims, ok := jwtToken.Claims.(jwt.MapClaims); ok {
			// Revoke a SAML-derived session when SAML was disabled at runtime or
			// its IdP trust was rotated (runtime revocation).
			if auth.SamlIssuedSessionRevoked(claims) {
				http.Redirect(w, r, "/web/login", http.StatusFound)
				return
			}
			if sub, ok := claims["sub"].(string); ok {
				dbConn := db.Shared()
				if dbConn != nil && !db.IsUserActive(dbConn, sub) {
					http.Redirect(w, r, "/web/login", http.StatusFound)
					return
				}
				ctx := context.WithValue(r.Context(), "userId", sub)
				r = r.WithContext(ctx)
			}
		}
		// Valid token, continue
		next.ServeHTTP(w, r)
	})
}
