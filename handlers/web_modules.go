package handlers

import "net/http"

// WebModulesHandler displays the DSC module (resource) library page.
func WebModulesHandler(w http.ResponseWriter, r *http.Request) {
	RenderPage(w, r, "modules.tmpl", "DSC Modules")
}
