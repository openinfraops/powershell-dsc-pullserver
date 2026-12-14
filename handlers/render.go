package handlers

import (
	"html/template"
	"net/http"
	"path/filepath"
	"sync"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/staticassets"
	"github.com/openinfraops/powershell-dsc-pullserver/utils"
)

// templateCache holds the parsed layout templates per page so the shared layout
// (layout + head + menu + footer) plus the page template are parsed once and
// re-used on every request, instead of re-reading and re-parsing the files from
// disk on each page load. It is populated lazily on first use and is safe for
// concurrent requests (a parsed *template.Template is safe for concurrent
// execution).
var templateCache sync.Map // pageTmpl -> *template.Template

// RenderPage serves a page rendered through the shared layout, with the active
// sidebar menu derived from the request path. It is the single place that
// parses and caches the layout and computes the sidebar active menu from the
// request path, so each page handler reduces to a one-line call and can never
// forget (or get wrong) the ActiveMenu key.
//
// Because the parsed templates are cached, edits to a .tmpl file require a
// server restart to take effect (the server is restarted on each release
// anyway), matching the content-hash behaviour of the static assets which are
// also indexed once at startup.
//
// The page template is looked up under templates/ relative to the executable.
// The response is written with the default 200 status unless the caller set a
// status before calling (e.g. the 404 handler writes 404 first). See
// ActiveMenuForPath for the path -> menu mapping.
func RenderPage(w http.ResponseWriter, r *http.Request, pageTmpl, title string) {
	RenderPageWithMenu(w, r, pageTmpl, title, ActiveMenuForPath(r.URL.Path))
}

// RenderPageWithMenu serves a page rendered through the shared layout with an
// explicit sidebar active menu key. Pass "" to highlight no menu item: used by
// the access-denied page, which should not reveal which admin route the user
// attempted to reach (the menu is rendered without any active item).
func RenderPageWithMenu(w http.ResponseWriter, r *http.Request, pageTmpl, title, activeMenu string) {
	tmpl, err := loadTemplate(pageTmpl)
	if err != nil {
		http.Error(w, "Template error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	data := map[string]interface{}{
		"Title":      title,
		"ActiveMenu": activeMenu,
	}
	if err := tmpl.ExecuteTemplate(w, "layout", data); err != nil {
		http.Error(w, "Render error: "+err.Error(), http.StatusInternalServerError)
	}
}

// loadTemplate returns the parsed template set for a page, parsing and caching
// it on first use. The key is the page template file name; each page gets its
// own set built from the shared layout plus its own page template. A failed
// parse is not cached, so a transient error leaves the page retryable.
func loadTemplate(pageTmpl string) (*template.Template, error) {
	if cached, ok := templateCache.Load(pageTmpl); ok {
		return cached.(*template.Template), nil
	}
	exeDir, err := utils.ExePath()
	if err != nil {
		return nil, err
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
		return nil, err
	}
	actual, _ := templateCache.LoadOrStore(pageTmpl, tmpl)
	return actual.(*template.Template), nil
}
