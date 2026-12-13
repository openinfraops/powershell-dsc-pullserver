package handlers

import (
	"net/http"
	"path/filepath"
	"github.com/openinfraops/powershell-dsc-pullserver/utils"
	"html/template"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/staticassets"
)

func WebModulesHandler(w http.ResponseWriter, r *http.Request) {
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
			   filepath.Join(baseDir, "templates/modules.tmpl"),
		   )
	   if err != nil {
		   http.Error(w, "Template error: "+err.Error(), http.StatusInternalServerError)
		   return
	   }
	   data := map[string]interface{}{
		   "Title": "DSC Modules",
		   "ActiveMenu": ActiveMenuForPath(r.URL.Path),
	   }
	   err = tmpl.ExecuteTemplate(w, "layout", data)
	   if err != nil {
		   http.Error(w, "Render error: "+err.Error(), http.StatusInternalServerError)
	   }
}
