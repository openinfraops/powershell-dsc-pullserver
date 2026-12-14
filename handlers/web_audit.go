package handlers

import "net/http"

// WebAuditHandler displays the audit log page (admin only).
func WebAuditHandler(w http.ResponseWriter, r *http.Request) {
	RenderPage(w, r, "audit.tmpl", "User Audit")
}
