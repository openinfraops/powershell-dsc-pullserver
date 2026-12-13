package handlers

import (
	"html/template"
	"net/http"
	"path/filepath"

	"github.com/openinfraops/powershell-dsc-pullserver/utils"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/staticassets"
)

// WebSecurityNotificationsHandler renders the admin page that lists reviewable
// security notifications (GET /web/admin/notifications).
func WebSecurityNotificationsHandler(w http.ResponseWriter, r *http.Request) {
	exeDir, err := utils.ExePath()
	if err != nil {
		http.Error(w, "Template error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	baseDir := filepath.Dir(exeDir)
	tmpl, err := template.New("layout.tmpl").
		Funcs(staticassets.FuncMap()).
		ParseFiles(
			filepath.Join(baseDir, "templates/layout.tmpl"),
			filepath.Join(baseDir, "templates/head.tmpl"),
			filepath.Join(baseDir, "templates/menu.tmpl"),
			filepath.Join(baseDir, "templates/footer.tmpl"),
			filepath.Join(baseDir, "templates/notifications.tmpl"),
		)
	if err != nil {
		http.Error(w, "Template error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	data := map[string]interface{}{
		"Title": "Security notifications",
		"ActiveMenu": ActiveMenuForPath(r.URL.Path),
	}
	if err := tmpl.ExecuteTemplate(w, "layout", data); err != nil {
		http.Error(w, "Render error: "+err.Error(), http.StatusInternalServerError)
	}
}
