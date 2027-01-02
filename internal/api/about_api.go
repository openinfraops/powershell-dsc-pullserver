package api

import (
	"database/sql"
	"encoding/json"
	"net/http"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/buildinfo"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

type aboutResponse struct {
	BuildVersion        string `json:"build_version"`
	DBVersion           string `json:"db_version,omitempty"`
	ReleaseCheckEnabled bool   `json:"release_check_enabled"`
	LatestRelease       string `json:"latest_release,omitempty"`
	LatestReleaseURL    string `json:"latest_release_url,omitempty"`
	UpdateAvailable     bool   `json:"update_available"`
	ReleaseCheckOK      bool   `json:"release_check_ok"`
}

// AboutAPIHandler returns application version details from build info and
// database metadata. The "latest release" information is maintained by the
// scheduled release_check task (which persists its result); this handler only
// surfaces the persisted value and never calls GitHub itself. When the task is
// disabled the response hides the block (release_check_enabled=false) so the
// About page does not show a stale or per-render value.
func AboutAPIHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		response := aboutResponse{BuildVersion: buildinfo.Version}

		var dbVersion sql.NullString
		err := db.QueryRow("SELECT db_version FROM dsc_infra_info WHERE id = 1").Scan(&dbVersion)
		if err != nil && err != sql.ErrNoRows {
			internalError(w, r, "about: read db_version", err)
			return
		}
		if dbVersion.Valid {
			response.DBVersion = dbVersion.String
		}

		releaseCheckEnabled := config.Current != nil && config.Current.DSCPullServer.EnableReleaseCheck
		response.ReleaseCheckEnabled = releaseCheckEnabled
		if releaseCheckEnabled {
			if storedState, storedErr := store.GetReleaseCheckState(db); storedErr == nil {
				response.LatestRelease = storedState.LatestRelease
				response.LatestReleaseURL = storedState.LatestReleaseURL
				response.UpdateAvailable = storedState.UpdateAvailable
				response.ReleaseCheckOK = storedState.ReleaseCheckOK
			}
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	}
}
