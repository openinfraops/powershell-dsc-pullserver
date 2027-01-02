package api

import (
	"database/sql"
	"fmt"
	"net/http"
	"sync"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

const consoleOnlyMessage = "Refused: an administrator chose to release the rings from the console only"

// rolloutSwitchesMu makes a change of the DSC settings or of the global pause one step.
var rolloutSwitchesMu sync.Mutex

// ConsoleReleaseOnly protects a route that can release a ring, or that gives an access to
// the console, or takes it away. While the setting rollout_console_only is on, it refuses the requests that
// do not come from a console session (#103).
func ConsoleReleaseOnly(dbConn *sql.DB, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if refuseOutsideConsole(w, r, dbConn) {
			return
		}
		next.ServeHTTP(w, r)
	})
}

// refuseOutsideConsole answers 403 and returns true when the request must come from the
// console and does not. When the setting cannot be read, the request is refused too.
func refuseOutsideConsole(w http.ResponseWriter, r *http.Request, dbConn *sql.DB) bool {
	if auth.FromConsole(r) {
		return false
	}
	on, err := store.RolloutConsoleOnly(dbConn)
	if err != nil {
		internalError(w, r, "read rollout_console_only", err)
		return true
	}
	if !on {
		return false
	}
	_ = store.InsertAudit(dbConn, config.Current.Database.Driver, currentUserEmail(r, dbConn), "rollout.console_only.refused", "deployment",
		fmt.Sprintf("Refused outside the console: %s %s", r.Method, r.URL.Path), auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
	http.Error(w, consoleOnlyMessage, http.StatusForbidden)
	return true
}
