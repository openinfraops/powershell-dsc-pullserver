package handlers

import (
	"html/template"
	"net/http"
	"path/filepath"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/staticassets"
	"github.com/openinfraops/powershell-dsc-pullserver/utils"
)

// RenderPage serves a page rendered through the shared layout (layout + head +
// menu + footer) with the given page template and title. It is the single place
// that parses the layout and computes the sidebar active menu from the request
// path, so each page handler reduces to a one-line call and can never forget
// (or get wrong) the ActiveMenu key.
//
// The page template is looked up under templates/ relative to the executable.
// The response is written with the default 200 status unless the caller set a
// status before calling (e.g. the 404 handler writes 404 first). See
// ActiveMenuForPath for the path -> menu mapping.
func RenderPage(w http.ResponseWriter, r *http.Request, pageTmpl, title string) {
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
			filepath.Join(baseDir, "templates/"+pageTmpl),
		)
	if err != nil {
		http.Error(w, "Template error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	data := map[string]interface{}{
		"Title":      title,
		"ActiveMenu": ActiveMenuForPath(r.URL.Path),
	}
	if err := tmpl.ExecuteTemplate(w, "layout", data); err != nil {
		http.Error(w, "Render error: "+err.Error(), http.StatusInternalServerError)
	}
}
