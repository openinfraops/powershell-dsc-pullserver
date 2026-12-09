package handlers

import (
	"encoding/json"
	"github.com/openinfraops/powershell-dsc-pullserver/internal"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	internaldb "github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
	"io/ioutil"
	"net/http"
)

// SAMLConfigAPIHandler handles GET and PUT for SAML config
func SAMLConfigAPIHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	configPath, err := internal.ConfigFilePath("config.json")
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]string{"error": "Failed to resolve config path"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		cfg := global.AppConfig
		if cfg == nil {
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(map[string]string{"error": "Failed to load config"})
			return
		}
		json.NewEncoder(w).Encode(cfg.SAML)
	case http.MethodPut:
		// Only allow admin (add your own middleware/check here)
		var newSAML schema.SAMLConfig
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
		candidate := *global.AppConfig
		candidate.SAML = newSAML
		newMw, newIssuer, err := auth.BuildSamlMiddleware(&candidate)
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
		global.AppConfig.SAML = newSAML

		// Atomically replace the live SAML middleware and IdP issuer so the
		// change takes effect immediately (disabling SAML removes the live
		// authentication path; rotating trust swaps the trust configuration),
		// without a restart.
		auth.InstallSamlMiddleware(newMw, newIssuer)

		// Audit the SAML config modification (opens a temporary DB connection)
		driverName := global.AppConfig.Database.Driver
		user := "?"
		if r.Context().Value("userId") != nil {
			if sub, ok := r.Context().Value("userId").(string); ok {
				user = sub
			}
		}
		dbConn := internaldb.Shared()
		_ = internaldb.InsertAudit(dbConn, driverName, user, "update", "saml_config", "Updated SAML configuration", "")

		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}
