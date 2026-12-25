package web

import "net/http"

// WebGroupsHandler displays the "Groups management" tab of the Deployment rings
// screen: the list of deployment groups (rings). It is readable by any
// authenticated user; only an administrator sees the create/edit controls (the
// page itself is not admin-gated so a `user` role can consult the rings read
// only — see groups.js, which hides the mutating controls for non-admins, and
// the API which refuses the writes).
// GET /web/rings/groups (any authenticated user)
func WebGroupsHandler(w http.ResponseWriter, r *http.Request) {
	RenderPage(w, r, "groups.tmpl", "Deployment rings")
}

// WebGroupEditHandler displays the edit page for a single deployment group:
// its details, membership rules, linked nodes and the sync action.
// GET /web/rings/groups/{id} (admin only)
func WebGroupEditHandler(w http.ResponseWriter, r *http.Request) {
	RenderPage(w, r, "group_edit.tmpl", "Edit deployment group")
}
