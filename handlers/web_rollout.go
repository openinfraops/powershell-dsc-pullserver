package handlers

import "net/http"

// WebRolloutHandler displays the progressive rollout tracking screen (deployment
// rings / gate). It is readable by any authenticated user (`user` role): it is
// linked from the main nav, not from the Administration menu. Mutating controls
// (force/freeze/policy/dependencies) are only rendered for admins and the API
// refuses them otherwise (defense in depth).
// GET /web/admin/rollout (any authenticated user)
func WebRolloutHandler(w http.ResponseWriter, r *http.Request) {
	RenderPage(w, r, "rollout.tmpl", "Deployment rollout")
}
