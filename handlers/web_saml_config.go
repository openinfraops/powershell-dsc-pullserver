package handlers

import "net/http"

// WebSAMLConfigHandler displays the SAML authentication configuration page
// (admin only).
func WebSAMLConfigHandler(w http.ResponseWriter, r *http.Request) {
	RenderPage(w, r, "saml_config.tmpl", "SAML Configuration")
}
