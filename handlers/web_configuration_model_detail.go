package handlers

import "net/http"

// WebConfigurationModelDetailHandler displays a single configuration model's
// detail page.
func WebConfigurationModelDetailHandler(w http.ResponseWriter, r *http.Request) {
	RenderPage(w, r, "configuration_model_detail.tmpl", "Configuration Detail")
}
