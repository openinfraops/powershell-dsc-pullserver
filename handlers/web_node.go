package handlers

import "net/http"

// WebNodeHandler displays a single node's detail page.
func WebNodeHandler(w http.ResponseWriter, r *http.Request) {
	RenderPage(w, r, "node.tmpl", "Node details")
}
