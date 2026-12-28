package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/xml"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"

	samlsp "github.com/crewjam/saml/samlsp"
)

// samlSessionCookie is the cookie of a SAML sign-in.
const samlSessionCookie = "saml_session"

// samlEncryption tells whether the last SAML sign-in was encrypted by the IdP. It is nil
// until the first sign-in: only the IdP decides, and nothing in its metadata tells it.
var samlEncryption atomic.Pointer[bool]

// ServeSaml serves a SAML endpoint, and records whether the answers of the IdP are
// encrypted. Only an answer that opened a session counts: it was verified, so nobody but
// the IdP can change the result.
func ServeSaml(mw *samlsp.Middleware, w http.ResponseWriter, r *http.Request) {
	mw.ServeHTTP(w, r)
	if r.Method != http.MethodPost || !opensSamlSession(w.Header()) {
		return
	}
	if response := r.PostFormValue("SAMLResponse"); response != "" {
		encrypted := hasEncryptedAssertion(response)
		samlEncryption.Store(&encrypted)
	}
}

// opensSamlSession tells whether an HTTP answer sets the session cookie of a SAML sign-in.
func opensSamlSession(h http.Header) bool {
	for _, c := range (&http.Response{Header: h}).Cookies() {
		if c.Name == samlSessionCookie && c.Value != "" {
			return true
		}
	}
	return false
}

// hasEncryptedAssertion tells whether an answer of the IdP, in base64, has an encrypted
// assertion.
func hasEncryptedAssertion(response string) bool {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(response))
	if err != nil {
		return false
	}
	// #nosec G709 -- nothing is deserialized: only the names of the elements are read, from an
	// answer that the SAML library already parsed and verified (see ServeSaml).
	dec := xml.NewDecoder(strings.NewReader(string(raw)))
	for depth := 0; ; {
		token, err := dec.Token()
		if err != nil {
			return false
		}
		switch e := token.(type) {
		case xml.StartElement:
			depth++
			if depth == 2 && e.Name.Local == "EncryptedAssertion" && e.Name.Space == "urn:oasis:names:tc:SAML:2.0:assertion" {
				return true
			}
		case xml.EndElement:
			depth--
		}
	}
}

// samlProcessKey signs the cookies of the SAML sign-in when the server has no SP key. It
// changes at each start: only the sign-ins in progress are lost.
var samlProcessKey = sync.OnceValues(func() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 2048) })
