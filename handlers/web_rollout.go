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

// WebRolloutRingHandler displays the dedicated detail page for a single
// deployment ring (gate state, promotion/failure parameters, dependencies,
// actions and history). Like the overview it is readable by any authenticated
// user; mutating controls are admin-only (hidden in the UI and refused by the
// API). The ring id is read client-side from the URL, so the template needs no
// per-request data.
// GET /web/admin/rollout/{id} (any authenticated user)
func WebRolloutRingHandler(w http.ResponseWriter, r *http.Request) {
	RenderPage(w, r, "rollout_ring.tmpl", "Ring detail")
}
