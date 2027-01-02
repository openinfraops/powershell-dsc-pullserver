package web

import (
	"context"
	"database/sql"
	"net/http"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
)

// WebJWTAuthMiddleware protects the web pages: a request without a valid console
// session is sent to the login page.
func WebJWTAuthMiddleware(dbConn *sql.DB, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		appCfg := config.Current
		if appCfg == nil || auth.ResolveJWTSecret(appCfg) == "" {
			http.Error(w, "Server configuration error: missing shared_secret", http.StatusInternalServerError)
			return
		}
		session, reason := auth.ResolveSession(r, dbConn, appCfg)
		if reason != "" {
			auth.RecordAuthRejection(reason)
			if reason == auth.AuthRejectUnavailable {
				http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
				return
			}
			http.Redirect(w, r, "/web/login", http.StatusFound)
			return
		}
		if session.MustChangePassword && r.URL.Path != auth.PasswordChangePage {
			http.Redirect(w, r, auth.PasswordChangePage, http.StatusFound)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), "userId", session.Email)))
	})
}
