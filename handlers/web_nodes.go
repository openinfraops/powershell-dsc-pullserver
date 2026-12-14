package handlers

import "net/http"

// WebNodesHandler displays the node view page (agent list, trash,
// purge, pre-registration).
func WebNodesHandler(w http.ResponseWriter, r *http.Request) {
	RenderPage(w, r, "nodes.tmpl", "Nodes")
}
