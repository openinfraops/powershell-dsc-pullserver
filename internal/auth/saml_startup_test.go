package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	samlsp "github.com/crewjam/saml/samlsp"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
)

const startupIdP = "https://idp.example.test/entity"

const startupMetadata = `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="` + startupIdP + `">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/sso"/>
  </IDPSSODescriptor>
</EntityDescriptor>`

// idpFunc plays the IdP: it returns the status and the body of an answer, or an error
// when the IdP is unreachable.
type idpFunc func() (int, string, error)

func (f idpFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	status, body, err := f()
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: status, Status: http.StatusText(status), Header: http.Header{},
		Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func idpDown() (int, string, error) { return 0, "", errors.New("connection refused") }

func setIdP(t *testing.T, f idpFunc) {
	t.Helper()
	resetSamlRuntime(t)
	prev := samlMetadataTransport
	samlMetadataTransport = f
	t.Cleanup(func() { samlMetadataTransport = prev })
}

// startupConfig returns a valid SAML configuration, with a real key and certificate.
func startupConfig(t *testing.T) *config.AppConfig {
	t.Helper()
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
	dir := t.TempDir()
	write := func(name, kind string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b}), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cfg := &config.AppConfig{}
	cfg.SAML.Enabled = true
	cfg.SAML.EntityID = "https://dsc.example.test"
	cfg.SAML.IdpMetadataURL = "https://idp.example.test/metadata.xml"
	cfg.SAML.SPKeyFile = write("sp.key", "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key))
	cfg.SAML.SPCertFile = write("sp.crt.pem", "CERTIFICATE", der)
	return cfg
}

func TestInitSamlMiddleware_IdPAnswers(t *testing.T) {
	setIdP(t, func() (int, string, error) { return http.StatusOK, startupMetadata, nil })
	if err := InitSamlMiddleware(t.Context(), startupConfig(t)); err != nil {
		t.Fatalf("InitSamlMiddleware: %v", err)
	}
	if !SamlActive() || SamlIdPIssuer() != startupIdP {
		t.Fatalf("active=%v issuer=%q", SamlActive(), SamlIdPIssuer())
	}
}

// The server must start when the IdP is down, with SAML sign-in closed.
func TestInitSamlMiddleware_IdPDown(t *testing.T) {
	for name, idp := range map[string]idpFunc{
		"unreachable":      idpDown,
		"error 503":        func() (int, string, error) { return http.StatusServiceUnavailable, "", nil },
		"maintenance page": func() (int, string, error) { return http.StatusOK, "<html>maintenance</html>", nil },
	} {
		t.Run(name, func(t *testing.T) {
			setIdP(t, idp)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if err := InitSamlMiddleware(ctx, startupConfig(t)); err != nil {
				t.Fatalf("the server must start: %v", err)
			}
			if SamlActive() {
				t.Fatal("SAML sign-in must stay closed")
			}
		})
	}
}

// An invalid configuration stops the startup, even when the IdP is down.
func TestInitSamlMiddleware_InvalidConfiguration(t *testing.T) {
	for name, change := range map[string]func(c *config.SAMLConfig){
		"missing key":         func(c *config.SAMLConfig) { c.SPKeyFile += ".missing" },
		"missing certificate": func(c *config.SAMLConfig) { c.SPCertFile += ".missing" },
		"metadata over http":  func(c *config.SAMLConfig) { c.IdpMetadataURL = "http://idp.example.test/metadata.xml" },
		"no metadata url":     func(c *config.SAMLConfig) { c.IdpMetadataURL = "" },
		"invalid entity id":   func(c *config.SAMLConfig) { c.EntityID = "https://[::1" },
	} {
		t.Run(name, func(t *testing.T) {
			setIdP(t, idpDown)
			cfg := startupConfig(t)
			change(&cfg.SAML)
			err := InitSamlMiddleware(t.Context(), cfg)
			if err == nil || errors.Is(err, ErrSamlMetadataUnavailable) {
				t.Fatalf("err = %v, want a configuration error", err)
			}
		})
	}
}

func TestRetrySamlMiddleware_InstallsOnceTheIdPAnswers(t *testing.T) {
	calls := 0
	setIdP(t, func() (int, string, error) {
		if calls++; calls < 3 {
			return idpDown()
		}
		return http.StatusOK, startupMetadata, nil
	})
	retrySamlMiddleware(t.Context(), startupConfig(t), samlInstalls(), time.Millisecond)
	if calls != 3 || !SamlActive() || SamlIdPIssuer() != startupIdP {
		t.Fatalf("calls=%d active=%v issuer=%q", calls, SamlActive(), SamlIdPIssuer())
	}
}

// A change made by an administrator during a retry wins over that retry.
func TestRetrySamlMiddleware_KeepsAChangeOfTheConfiguration(t *testing.T) {
	var chosen *samlsp.Middleware
	issuer := ""
	setIdP(t, func() (int, string, error) {
		InstallSamlMiddleware(chosen, issuer)
		return http.StatusOK, startupMetadata, nil
	})
	cfg := startupConfig(t)

	retrySamlMiddleware(t.Context(), cfg, samlInstalls(), time.Millisecond)
	if SamlActive() {
		t.Fatal("SAML was disabled meanwhile: it must stay disabled")
	}

	chosen, issuer = activeTestMiddleware(t), "https://other.example.test"
	retrySamlMiddleware(t.Context(), cfg, samlInstalls(), time.Millisecond)
	if CurrentSamlMiddleware() != chosen || SamlIdPIssuer() != issuer {
		t.Fatalf("issuer = %q, want the one of the new configuration", SamlIdPIssuer())
	}
}

func TestRetrySamlMiddleware_StopsWithTheServer(t *testing.T) {
	setIdP(t, idpDown)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() {
		retrySamlMiddleware(ctx, startupConfig(t), samlInstalls(), time.Millisecond)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the retries go on after the shutdown")
	}
}
