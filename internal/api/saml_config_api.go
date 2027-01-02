package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// SAMLConfigAPIHandler handles GET and PUT for SAML config
func SAMLConfigAPIHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			cfg := config.Current
			if cfg == nil {
				w.WriteHeader(http.StatusInternalServerError)
				json.NewEncoder(w).Encode(map[string]string{"error": "Failed to load config"})
				return
			}
			answer := struct {
				config.SAMLConfig
				// Read only: a PUT ignores it.
				MetadataStatus auth.SamlMetadataStatus `json:"idp_metadata_status"`
			}{cfg.SAML, auth.CurrentSamlMetadataStatus(cfg.SAML)}
			json.NewEncoder(w).Encode(answer)
		case http.MethodPut:
			// Only allow admin (add your own middleware/check here)
			// A client that does not know the fields added in 2.0.1 must not erase them.
			newSAML := config.SAMLConfig{
				IdpMetadataMode:       config.Current.SAML.IdpMetadataMode,
				IdpMetadataFile:       config.Current.SAML.IdpMetadataFile,
				IdpMetadataMaxAgeDays: config.Current.SAML.IdpMetadataMaxAgeDays,
			}
			if err := json.NewDecoder(r.Body).Decode(&newSAML); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				json.NewEncoder(w).Encode(map[string]string{"error": "Invalid JSON"})
				return
			}
			if err := newSAML.ValidateMetadata(); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
				return
			}
			// Fail-closed: when SAML is (or is about to be) configured with a
			// metadata URL, it must be an absolute HTTPS URL. An HTTP/downgradeable
			// metadata URL lets an on-path attacker substitute the IdP signing key
			// and forge an admin assertion. Rejecting it here prevents persisting an
			// insecure value; the same validation runs at startup.
			// The offline mode never uses the URL, and the page hides it.
			if mode, _ := newSAML.MetadataMode(); newSAML.IdpMetadataURL != "" && mode != config.SAMLMetadataOffline {
				if err := auth.ValidateSAMLMetadataURL(newSAML.IdpMetadataURL); err != nil {
					w.WriteHeader(http.StatusBadRequest)
					json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
					return
				}
			}
			// Fail-closed: rebuild the SAML middleware from the proposed configuration
			// BEFORE persisting anything. If the new config is invalid or the IdP
			// metadata cannot be fetched, we return an error and leave the running
			// configuration (routes + middleware + file) untouched — we never report
			// success for a change that did not take effect.
			candidate := *config.Current
			candidate.SAML = newSAML
			build, err := auth.BuildSaml(&candidate)
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				json.NewEncoder(w).Encode(map[string]string{"error": "Failed to build SAML middleware from the updated configuration: " + err.Error()})
				return
			}
			err = config.UpdateConfigFile(func(fullConfig map[string]interface{}) { fullConfig["saml"] = newSAML })
			if err != nil {
				slog.Error("[CONFIG] The SAML settings could not be written to the configuration file", "error", err)
				w.WriteHeader(http.StatusInternalServerError)
				json.NewEncoder(w).Encode(map[string]string{"error": "Failed to write config"})
				return
			}
			// Update the in-memory global config (hot reload)
			config.Current.SAML = newSAML

			// Atomically replace the live SAML middleware and IdP issuer so the
			// change takes effect immediately (disabling SAML removes the live
			// authentication path; rotating trust swaps the trust configuration),
			// without a restart.
			build.Install(context.Background()) // outlives the request

			// Audit the SAML config modification (opens a temporary DB connection)
			driverName := config.Current.Database.Driver
			user := currentUserEmail(r, dbConn)
			_ = store.InsertAudit(dbConn, driverName, user, "update", "saml_config", "Updated SAML configuration", auth.ClientIP(r, config.Current.WebUI.TrustedProxies))

			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}
}
