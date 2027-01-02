package web

import (
	"crypto/sha256"
	"encoding/json"
	"log/slog"
	"net/http"
	"sync"
	"time"

	samlsp "github.com/crewjam/saml/samlsp"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
)

// samlLoginWindow is how long after the IdP's answer its result may open a console
// session. The browser follows the redirect at once; the library itself would
// accept the saml_session cookie for an hour.
const samlLoginWindow = 2 * time.Minute

// samlUses remembers the SAML sessions already used to sign in. It only has to
// cover samlLoginWindow, so it stays in memory.
type samlUses struct {
	mu   sync.Mutex
	used map[[sha256.Size]byte]time.Time // when each one stops being acceptable
}

// take reports whether the SAML session may open a console session, and marks it
// used. It is identified by its verified content: the same signed cookie can be
// written in several ways.
func (u *samlUses) take(claims samlsp.JWTSessionClaims, now time.Time) bool {
	if claims.IssuedAt == nil {
		return false
	}
	end := claims.IssuedAt.Add(samlLoginWindow)
	if !now.Before(end) {
		return false
	}
	content, err := json.Marshal(claims)
	if err != nil {
		return false
	}
	id := sha256.Sum256(content)
	u.mu.Lock()
	defer u.mu.Unlock()
	for k, e := range u.used {
		if !now.Before(e) {
			delete(u.used, k)
		}
	}
	if _, used := u.used[id]; used {
		return false
	}
	u.used[id] = end
	return true
}

// SAMLSingleUse lets each answer of the IdP open one console session, right after
// it was received. Without it, a copy of the saml_session cookie would open a new
// session after a logout. Otherwise the cookie is dropped and the sign-in starts
// again at the IdP.
func SAMLSingleUse(next http.Handler) http.Handler {
	uses := &samlUses{used: make(map[[sha256.Size]byte]time.Time)}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := samlsp.SessionFromContext(r.Context()).(samlsp.JWTSessionClaims)
		if !ok {
			http.Error(w, "SAML session invalid", http.StatusForbidden)
			return
		}
		if uses.take(claims, time.Now()) {
			next.ServeHTTP(w, r)
			return
		}
		mw := auth.CurrentSamlMiddleware()
		if mw == nil || mw.Session == nil {
			http.Error(w, "SAML session invalid", http.StatusForbidden)
			return
		}
		if err := mw.Session.DeleteSession(w, r); err != nil {
			slog.Error("[SAML] drop used session", "error", err)
			http.Error(w, "Internal error", http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "/web/login/saml", http.StatusFound)
	})
}
