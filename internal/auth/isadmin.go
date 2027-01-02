package auth

import (
	"database/sql"
	"net/http"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// IsAdmin reports whether the current user is an active admin. It reads the
// credential in the same order as the authentication middleware: the console
// session (cookie, else "Authorization: Bearer"), then the API token
// ("Authorization: Token"). The role comes from the database.
func IsAdmin(r *http.Request, dbConn *sql.DB) bool {
	if token, _ := sessionToken(r); token != "" {
		if config.Current == nil {
			return false
		}
		s, reason := ResolveSession(r, dbConn, config.Current)
		return reason == "" && !s.MustChangePassword && s.Role == "admin"
	}
	apiToken, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Token ")
	if !ok {
		return false
	}
	userId, err := store.CheckAPIToken(dbConn, apiToken)
	// A deactivated user must not retain administrator access via a still valid
	// API token (GHSA-5x62).
	if err != nil || userId <= 0 || !store.IsUserActiveByID(dbConn, userId) {
		return false
	}
	var role string
	if err := dbConn.QueryRow("SELECT role FROM users WHERE id = ?", userId).Scan(&role); err != nil {
		return false
	}
	return role == "admin"
}
