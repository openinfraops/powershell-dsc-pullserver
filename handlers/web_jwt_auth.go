package handlers

import (
	"net/http"
	"strings"
	"github.com/golang-jwt/jwt/v5"
	"go-dsc-pull/internal/auth"
	"go-dsc-pull/internal/global"
	"fmt"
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
		// Valid token, continue
		next.ServeHTTP(w, r)
	})
}
