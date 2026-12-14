package middleware

import (
    "net/http"
    "database/sql"
    "github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
)

// WebAdminOnly returns a middleware that restricts access to admins (calls renderDenied on failure)
func WebAdminOnly(dbConn *sql.DB, renderDenied func(http.ResponseWriter, *http.Request)) func(http.Handler) http.Handler {
    return func(next http.Handler) http.Handler {
        return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
            if !auth.IsAdmin(r, dbConn) {
                w.WriteHeader(http.StatusForbidden)
                renderDenied(w, r)
                return
            }
            next.ServeHTTP(w, r)
        })
    }
}
