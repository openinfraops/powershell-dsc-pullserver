package handlers

import "net/http"

// ProfileHandler serves the user profile page.
func ProfileHandler(w http.ResponseWriter, r *http.Request) {
	RenderPage(w, r, "profile.tmpl", "User Profile")
}
