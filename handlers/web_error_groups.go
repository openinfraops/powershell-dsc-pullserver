package handlers

import "net/http"

// WebErrorGroupsHandler displays the DSC error groups page.
func WebErrorGroupsHandler(w http.ResponseWriter, r *http.Request) {
	RenderPage(w, r, "error_groups.tmpl", "DSC Errors")
}
