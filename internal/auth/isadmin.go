package auth

import (
	"database/sql"
	"fmt"
	"net/http"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"

	"github.com/golang-jwt/jwt/v5"
)

// IsAdmin reports whether the current user (JWT or API token) is an admin.
// Supports both the "Bearer <jwt>" header (JWT) and the "Token <token>" header
// (API token), as well as a JWT cookie.
func IsAdmin(r *http.Request, dbConn *sql.DB) bool {
	auth := r.Header.Get("Authorization")
	var tokenStr string

	// API token: resolves the user via its id, then checks the role.
	if strings.HasPrefix(auth, "Token ") {
		tokenStr = strings.TrimPrefix(auth, "Token ")
		userId, err := store.CheckAPIToken(dbConn, tokenStr)
		if err != nil || userId <= 0 {
			return false
		}
		// A deactivated user must not retain administrator access via a still
		// valid API token (GHSA-5x62).
		if !store.IsUserActiveByID(dbConn, userId) {
			return false
		}
		var role string
		if err := dbConn.QueryRow("SELECT role FROM users WHERE id = ?", userId).Scan(&role); err != nil {
			return false
		}
		return role == "admin"
	}

	if strings.HasPrefix(auth, "Bearer ") {
		tokenStr = strings.TrimPrefix(auth, "Bearer ")
	} else {
		// Try cookies in priority order: jwt_token, jwt, token
		cookie, err := r.Cookie("jwt_token")
		if err == nil && cookie.Value != "" {
			tokenStr = cookie.Value
		} else {
			cookie, err := r.Cookie("jwt")
			if err == nil && cookie.Value != "" {
				tokenStr = cookie.Value
			} else {
				cookie, err := r.Cookie("token")
				if err == nil && cookie.Value != "" {
					tokenStr = cookie.Value
				} else {
					return false
				}
			}
		}
	}

	appCfg := config.Current
	if appCfg == nil {
		return false
	}
	// ResolveJWTSecret is the single source of truth (JWT_SECRET env override,
	// then web_ui.shared_secret, then dsc_pullserver.shared_secret), so the
	// verification key always matches the key the login flow signs with.
	secretValue := ResolveJWTSecret(appCfg)
	if secretValue == "" {
		return false
	}
	secret := []byte(secretValue)

	token, err := jwt.Parse(tokenStr, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return secret, nil
	})
	if err != nil || !token.Valid {
		return false
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok || claims["sub"] == nil {
		return false
	}
	emailRaw := claims["sub"]
	email, ok := emailRaw.(string)
	if !ok || email == "" {
		return false
	}

	// A deactivated user must not be treated as an administrator even while
	// holding a still-valid JWT (GHSA-5x62).
	if !store.IsUserActive(dbConn, email) {
		return false
	}

	_, role, err := store.GetUserRole(dbConn, email)
	if err != nil {
		return false
	}
	return role == "admin"
}
