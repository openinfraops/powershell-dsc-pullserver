package handlers

import "net/http"

// WebSecurityNotificationsHandler displays the reviewable security
// notifications page (admin only).
func WebSecurityNotificationsHandler(w http.ResponseWriter, r *http.Request) {
	RenderPage(w, r, "notifications.tmpl", "Security notifications")
}
