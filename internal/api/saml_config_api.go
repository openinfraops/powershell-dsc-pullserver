package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"io/ioutil"
	"net/http"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"
)

// SAMLConfigAPIHandler handles GET and PUT for SAML config
func SAMLConfigAPIHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		configPath, err := config.ConfigFilePath("config.json")
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(map[string]string{"error": "Failed to resolve config path"})
			return
		}
		switch r.Method {
		case http.MethodGet:
			cfg := config.Current
			if cfg == nil {
				w.WriteHeader(http.StatusInternalServerError)
				json.NewEncoder(w).Encode(map[string]string{"error": "Failed to load config"})
				return
			}
			json.NewEncoder(w).Encode(cfg.SAML)
		case http.MethodPut:
			// Only allow admin (add your own middleware/check here)
			// A client that does not know idp_metadata_file must not erase it.
			newSAML := config.SAMLConfig{IdpMetadataFile: config.Current.SAML.IdpMetadataFile}
			if err := json.NewDecoder(r.Body).Decode(&newSAML); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				json.NewEncoder(w).Encode(map[string]string{"error": "Invalid JSON"})
				return
			}
			// Fail-closed: when SAML is (or is about to be) configured with a
			// metadata URL, it must be an absolute HTTPS URL. An HTTP/downgradeable
			// metadata URL lets an on-path attacker substitute the IdP signing key
			// and forge an admin assertion. Rejecting it here prevents persisting an
			// insecure value; the same validation runs at startup.
			if newSAML.IdpMetadataURL != "" {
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
			// Load the existing config file
			fileData, err := ioutil.ReadFile(configPath)
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				json.NewEncoder(w).Encode(map[string]string{"error": "Failed to read config file"})
				return
			}
			var fullConfig map[string]interface{}
			if err := json.Unmarshal(fileData, &fullConfig); err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				json.NewEncoder(w).Encode(map[string]string{"error": "Failed to decode config"})
				return
			}
			// Overwrite SAML config
			fullConfig["saml"] = newSAML
			// Write back to file
			data, err := json.MarshalIndent(fullConfig, "", "  ")
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				json.NewEncoder(w).Encode(map[string]string{"error": "Failed to marshal config"})
				return
			}
			if err := ioutil.WriteFile(configPath, data, 0644); err != nil {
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
			_ = store.InsertAudit(dbConn, driverName, user, "update", "saml_config", "Updated SAML configuration", "")

			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}
}
