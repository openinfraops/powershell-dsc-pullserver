package routes

import (
	"net/http"
	"path/filepath"

	"github.com/openinfraops/powershell-dsc-pullserver/handlers"
	"github.com/openinfraops/powershell-dsc-pullserver/utils"
)

// WebLoginHandler serves the login page
func WebLoginHandler(w http.ResponseWriter, r *http.Request) {
	exeDir, err := utils.ExePath()
	if err != nil {
		http.Error(w, "Template error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	baseDir := filepath.Dir(exeDir)
	loginPath := filepath.Join(baseDir, "templates/login.tmpl")
	http.ServeFile(w, r, loginPath)
}

// WebUsersHandler serves the users page
func WebUsersHandler(w http.ResponseWriter, r *http.Request) {
	handlers.RenderPage(w, r, "users.tmpl", "Users")
}

// WebUserEditHandler serves the user edit page
func WebUserEditHandler(w http.ResponseWriter, r *http.Request) {
	handlers.RenderPage(w, r, "user_edit.tmpl", "Edit User")
}

// WebUserPasswordHandler serves the user password page
func WebUserPasswordHandler(w http.ResponseWriter, r *http.Request) {
	handlers.RenderPage(w, r, "user_password.tmpl", "User Password")
}
