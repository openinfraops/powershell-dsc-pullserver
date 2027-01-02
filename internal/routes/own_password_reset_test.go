package routes

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// duringBody runs a function when the handler starts to read the body of the request: the
// middleware has already read the session.
type duringBody struct {
	io.Reader
	run func()
}

func (b *duringBody) Read(p []byte) (int, error) {
	if b.run != nil {
		b.run()
		b.run = nil
	}
	return b.Reader.Read(p)
}

// A stolen session must not reset the password of its own account, even when it changes the
// e-mail of the account while the request is read.
func TestOwnPasswordResetIsRefusedWhenTheEmailChanges(t *testing.T) {
	for _, oldEmailGoesTo := range []string{"", "user@matrix.local"} {
		l := newSessionLab(t)
		session, id := l.login("admin@matrix.local"), l.userID("admin@matrix.local")
		other := l.userID("user@matrix.local")
		body := &duringBody{strings.NewReader(`{"new_password":"chosen by the thief"}`), func() {
			rename := func(id any, email, role string) {
				w := l.do(http.MethodPut, fmt.Sprintf("/api/v1/users/%v", id), fmt.Sprintf(`{"first_name":"A","last_name":"B","email":%q,"role":%q,"is_active":true}`, email, role), session)
				if w.Code != http.StatusOK {
					t.Fatalf("rename: %d %s", w.Code, w.Body)
				}
			}
			rename(id, "renamed@matrix.local", "admin")
			if oldEmailGoesTo != "" {
				rename(other, "admin@matrix.local", "user")
			}
		}}
		r := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/users/%d/password", id), body)
		r.AddCookie(session)
		w := httptest.NewRecorder()
		l.mux.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "your own account") {
			t.Errorf("old e-mail given to %q: %d %s, want 403", oldEmailGoesTo, w.Code, w.Body)
		}
	}
}
