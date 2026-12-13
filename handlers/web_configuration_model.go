package handlers

import "net/http"

// WebConfigurationModelHandler displays the configuration models list page.
func WebConfigurationModelHandler(w http.ResponseWriter, r *http.Request) {
	RenderPage(w, r, "configuration_model.tmpl", "Configuration Models")
}
