package handlers

import "net/http"

// WebGroupsHandler displays the deployment groups (rings) list page.
// GET /web/admin/groups (admin only)
func WebGroupsHandler(w http.ResponseWriter, r *http.Request) {
	RenderPage(w, r, "groups.tmpl", "Deployment groups")
}

// WebGroupEditHandler displays the edit page for a single deployment group:
// its details, membership rules, linked nodes and the sync action.
// GET /web/admin/groups/{id} (admin only)
func WebGroupEditHandler(w http.ResponseWriter, r *http.Request) {
	RenderPage(w, r, "group_edit.tmpl", "Edit deployment group")
}
