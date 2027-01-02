package routes

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/web"
)

// WebLoginHandler serves the login page
func WebLoginHandler(w http.ResponseWriter, r *http.Request) {
	// Validate the `next` redirect target server-side (item 7): a session-expired
	// modal navigates to /web/login?next=<current path>, so a forged value must
	// not become an open redirect. A bad target is dropped (default console root).
	if nxt := r.URL.Query().Get("next"); nxt != "" && !web.SafeNext(nxt) {
		http.Redirect(w, r, "/web/login", http.StatusFound)
		return
	}
	serveStandalonePage(w, r, "login.tmpl")
}

// WebPasswordHandler serves the page where a user must choose a new password. It has no menu:
// this session cannot do anything else yet.
func WebPasswordHandler(w http.ResponseWriter, r *http.Request) {
	serveStandalonePage(w, r, "password.tmpl")
}

// serveStandalonePage serves a page that does not use the common layout.
func serveStandalonePage(w http.ResponseWriter, r *http.Request, name string) {
	f, err := web.TemplatesFS().Open(name)
	if err != nil {
		slog.Error("open page", "name", name, "error", err)
		http.Error(w, "Internal error", http.StatusInternalServerError)
		return
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		slog.Error("read page", "name", name, "error", err)
		http.Error(w, "Internal error", http.StatusInternalServerError)
		return
	}
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(data))
}

// WebUsersHandler serves the users page
func WebUsersHandler(w http.ResponseWriter, r *http.Request) {
	web.RenderPage(w, r, "users.tmpl", "Users")
}

// WebUserEditHandler serves the user edit page
func WebUserEditHandler(w http.ResponseWriter, r *http.Request) {
	web.RenderPage(w, r, "user_edit.tmpl", "Edit User")
}

// WebUserPasswordHandler serves the user password page
func WebUserPasswordHandler(w http.ResponseWriter, r *http.Request) {
	web.RenderPage(w, r, "user_password.tmpl", "User Password")
}
