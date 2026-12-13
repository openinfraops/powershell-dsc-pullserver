package handlers

import "net/http"

// WebDscSettingsHandler displays the DSC settings page (admin only).
func WebDscSettingsHandler(w http.ResponseWriter, r *http.Request) {
	RenderPage(w, r, "dsc_settings.tmpl", "DSC Settings")
}
