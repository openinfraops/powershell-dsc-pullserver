package handlers

import (
	"html/template"
	"net/http"
	"path/filepath"

	"github.com/openinfraops/powershell-dsc-pullserver/utils"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/staticassets"
)

// WebSchedulerConfigHandler serves the scheduler page. It is reachable by any
// authenticated user; the read-only task list and history are shown to all,
// while configuration and manual task execution are gated to admins (see
// web/scheduler_config.js).
func WebSchedulerConfigHandler(w http.ResponseWriter, r *http.Request) {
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
			filepath.Join(baseDir, "templates/scheduler_config.tmpl"),
		)
	if err != nil {
		http.Error(w, "Template error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	data := map[string]interface{}{"Title": "Scheduler", "ActiveMenu": ActiveMenuForPath(r.URL.Path)}
	err = tmpl.ExecuteTemplate(w, "layout", data)
	if err != nil {
		http.Error(w, "Render error: "+err.Error(), http.StatusInternalServerError)
	}
}
