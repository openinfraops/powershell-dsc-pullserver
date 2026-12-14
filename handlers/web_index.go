package handlers

import "net/http"

// WebIndexHandler displays the dashboard (index) page.
func WebIndexHandler(w http.ResponseWriter, r *http.Request) {
	RenderPage(w, r, "index.tmpl", "DSC Admin Panel")
}

// NotFoundHandler displays the 404 page with the theme.
func NotFoundHandler(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusNotFound)
	RenderPage(w, r, "404.tmpl", "404 - Page Not Found")
}
