package handlers

import "net/http"

// WebNodePropertiesHandler displays a node's properties editor.
func WebNodePropertiesHandler(w http.ResponseWriter, r *http.Request) {
	RenderPage(w, r, "node_properties.tmpl", "Node properties")
}

// WebPropertiesHandler displays the properties editor.
func WebPropertiesHandler(w http.ResponseWriter, r *http.Request) {
	RenderPage(w, r, "properties.tmpl", "Properties")
}
