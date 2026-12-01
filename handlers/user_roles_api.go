package handlers

import (
	"encoding/json"
	"net/http"
)

// UserRolesHandler returns the list of available profiles
func UserRolesHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		roles := []string{"user", "admin"}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(roles)
	}
}
