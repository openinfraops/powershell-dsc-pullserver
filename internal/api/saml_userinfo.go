package api

import (
	"encoding/json"
	"net/http"

	"github.com/crewjam/saml/samlsp"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
)

// SAMLUserInfoHandler exposes the user info extracted from SAML claims according to the mapping
func SAMLUserInfoHandler(w http.ResponseWriter, r *http.Request) {
	sess := samlsp.SessionFromContext(r.Context())
	if sess == nil {
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(map[string]string{"error": "no SAML session"})
		return
	}
	mapping, _ := config.GetSAMLUserMapping()
	attrs := map[string]string{}
	if custom, ok := sess.(interface{ GetAttributes() map[string][]string }); ok {
		for samlClaim, localField := range mapping {
			values := custom.GetAttributes()[samlClaim]
			if len(values) > 0 {
				attrs[localField] = values[0]
			}
		}
	}
	json.NewEncoder(w).Encode(attrs)
}
