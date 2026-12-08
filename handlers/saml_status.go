package handlers

import (
	"encoding/json"
	"net/http"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
)

// SAMLStatusHandler returns whether SAML is enabled
func SAMLStatusHandler(w http.ResponseWriter, r *http.Request) {
	   cfg := global.AppConfig
	   if cfg == nil {
		   w.WriteHeader(http.StatusInternalServerError)
		   json.NewEncoder(w).Encode(map[string]bool{"enabled": false})
		   return
	   }
	   json.NewEncoder(w).Encode(map[string]bool{"enabled": cfg.SAML.Enabled})
}
