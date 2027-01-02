package routes

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/crewjam/saml"
	samlsp "github.com/crewjam/saml/samlsp"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
)

const samlLabIdP = "https://idp.example.test/entity"

// installSamlLab runs the real SAML middleware against a fictitious IdP. It returns
// a function that gives the saml_session cookie set after an IdP answer received
// at the given time.
func installSamlLab(t *testing.T) func(at time.Time) *http.Cookie {
	t.Helper()
	config.Current.SAML.Enabled = true
	config.Current.SAML.UserMapping.Email = "email"
	config.Current.SAML.GroupMapping.Attribute = "groups"
	config.Current.SAML.GroupMapping.AdminValue = "dsc-admin"
	config.Current.SAML.GroupMapping.UserValue = "dsc-user"
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "sp"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	mw, err := samlsp.New(samlsp.Options{
		URL: url.URL{Scheme: "https", Host: "example.com"}, Key: key, Certificate: cert, CookieName: "saml_session",
		IDPMetadata: &saml.EntityDescriptor{EntityID: samlLabIdP, IDPSSODescriptors: []saml.IDPSSODescriptor{{
			SingleSignOnServices: []saml.Endpoint{{Binding: saml.HTTPRedirectBinding, Location: "https://idp.example.test/sso"}},
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	auth.InstallSamlMiddleware(mw, samlLabIdP)
	t.Cleanup(func() { auth.InstallSamlMiddleware(nil, "") })

	return func(at time.Time) *http.Cookie {
		t.Helper()
		provider, ok := mw.Session.(samlsp.CookieSessionProvider)
		if !ok {
			t.Fatalf("session provider = %T", mw.Session)
		}
		attr := func(name, value string) saml.Attribute {
			return saml.Attribute{Name: name, Values: []saml.AttributeValue{{Value: value}}}
		}
		s, err := provider.Codec.New(&saml.Assertion{
			Subject:             &saml.Subject{NameID: &saml.NameID{Value: "bob-id", Format: string(saml.PersistentNameIDFormat)}},
			AttributeStatements: []saml.AttributeStatement{{Attributes: []saml.Attribute{attr("email", "bob@example.test"), attr("groups", "dsc-user")}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		claims := s.(samlsp.JWTSessionClaims)
		claims.IssuedAt.Time = at.Truncate(time.Second)
		value, err := provider.Codec.Encode(claims)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Cookie{Name: "saml_session", Value: value}
	}
}

// samlLogin follows /web/login/saml and returns the console cookie, or nil.
func (l *sessionLab) samlLogin(c *http.Cookie) (*http.Cookie, *httptest.ResponseRecorder) {
	w := l.do(http.MethodGet, "/web/login/saml", "", c)
	for _, k := range w.Result().Cookies() {
		if k.Name == "jwt_token" && k.Value != "" {
			return k, w
		}
	}
	return nil, w
}

func TestSAMLSessionOpensOneConsoleSession(t *testing.T) {
	l := newSessionLab(t)
	answer := installSamlLab(t)
	samlCookie := answer(time.Now())

	console, w := l.samlLogin(samlCookie)
	if console == nil {
		t.Fatalf("SAML login: %d %s", w.Code, w.Body.String())
	}
	l.wantSession("after the SAML login", console, true)
	l.do(http.MethodPost, "/api/v1/logout", "", console)
	l.wantSession("after the logout", console, false)

	// The same signed token written differently: the last base64url character of an
	// RSA-2048 signature has unused bits.
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	v := samlCookie.Value
	rewritten := v[:len(v)-1] + string(alphabet[strings.IndexByte(alphabet, v[len(v)-1])^1])
	sig := func(s string) string {
		b, err := base64.RawURLEncoding.DecodeString(s[strings.LastIndexByte(s, '.')+1:])
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if sig(rewritten) != sig(v) {
		t.Fatal("the rewritten cookie must carry the same signature")
	}

	for name, value := range map[string]string{"copied cookie": v, "rewritten cookie": rewritten} {
		again, w := l.samlLogin(&http.Cookie{Name: "saml_session", Value: value})
		if again != nil {
			t.Fatalf("%s: a new console session was opened after the logout", name)
		}
		if loc := w.Header().Get("Location"); loc != "/web/login/saml" {
			t.Fatalf("%s: %d %q, want a new sign-in", name, w.Code, loc)
		}
		dropped := false
		for _, k := range w.Result().Cookies() {
			dropped = dropped || k.Name == "saml_session" && (k.MaxAge < 0 || k.Value == "")
		}
		if !dropped {
			t.Fatalf("%s: saml_session must be dropped, or the browser would loop", name)
		}
	}
	// Without the cookie, the sign-in starts again at the IdP.
	if _, w := l.samlLogin(nil); !strings.HasPrefix(w.Header().Get("Location"), "https://idp.example.test/sso") {
		t.Fatalf("new sign-in: %d %q, want the IdP", w.Code, w.Header().Get("Location"))
	}
	// A new answer of the IdP opens a new session.
	if c, w := l.samlLogin(answer(time.Now().Add(-2 * time.Second))); c == nil {
		t.Fatalf("new IdP answer: %d %s", w.Code, w.Body.String())
	}
}

func TestSAMLSessionTooOldIsRefused(t *testing.T) {
	l := newSessionLab(t)
	answer := installSamlLab(t)
	if c, _ := l.samlLogin(answer(time.Now().Add(-3 * time.Minute))); c != nil {
		t.Fatal("an unused but old SAML session opened a console session")
	}
	if c, w := l.samlLogin(answer(time.Now().Add(-time.Minute))); c == nil {
		t.Fatalf("one minute after the IdP answer: %d %s", w.Code, w.Body.String())
	}
}

// Without a live middleware, SAML sign-in is refused, and the page says whether SAML is
// disabled or its IdP is unreachable.
func TestSAMLSignInWithoutMiddleware(t *testing.T) {
	l := newSessionLab(t)
	auth.InstallSamlMiddleware(nil, "")
	for _, tc := range []struct {
		enabled bool
		want    string
	}{
		{true, "/web/login?error=saml_unavailable"},
		{false, "/web/login?error=deny"},
	} {
		config.Current.SAML.Enabled = tc.enabled
		for _, path := range []string{"/web/login/saml", "/saml/login"} {
			w := l.do(http.MethodGet, path, "", nil)
			if loc := w.Header().Get("Location"); w.Code != http.StatusFound || loc != tc.want {
				t.Errorf("%s enabled=%v: %d %q, want %q", path, tc.enabled, w.Code, loc, tc.want)
			}
		}
	}
}

// The routes read the live middleware at each request: SAML can open after the startup.
func TestSAMLSignInOpensAfterTheStartup(t *testing.T) {
	l := newSessionLab(t)
	auth.InstallSamlMiddleware(nil, "")
	config.Current.SAML.Enabled = true
	if w := l.do(http.MethodGet, "/web/login/saml", "", nil); !strings.Contains(w.Header().Get("Location"), "saml_unavailable") {
		t.Fatalf("SAML closed: %d %q", w.Code, w.Header().Get("Location"))
	}
	answer := installSamlLab(t)
	if w := l.do(http.MethodGet, "/web/login/saml", "", nil); !strings.HasPrefix(w.Header().Get("Location"), "https://idp.example.test/sso") {
		t.Fatalf("SAML open: %d %q, want the IdP", w.Code, w.Header().Get("Location"))
	}
	if c, w := l.samlLogin(answer(time.Now())); c == nil {
		t.Fatalf("sign-in: %d %s", w.Code, w.Body.String())
	}
}
