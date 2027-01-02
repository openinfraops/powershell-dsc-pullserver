package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"html"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crewjam/saml"
	samlsp "github.com/crewjam/saml/samlsp"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
)

// testIdP is an IdP that signs its answers, and encrypts them when the server gives it a
// certificate.
type testIdP struct {
	entityID string
	key      *rsa.PrivateKey
	cert     *x509.Certificate
}

func newTestIdP(entityID string) testIdP {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "idp"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return testIdP{entityID, key, cert}
}

func keyDescriptor(use, data string) string {
	return `<KeyDescriptor use="` + use + `"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>` + data + `</X509Certificate></X509Data></KeyInfo></KeyDescriptor>`
}

func metadataWith(entityID, keys, services string) string {
	return `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="` + entityID + `">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` + keys + services + `</IDPSSODescriptor>
</EntityDescriptor>`
}

const testSSO = `<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/sso"/>`

func (i testIdP) metadata() string {
	return metadataWith(i.entityID, keyDescriptor("signing", base64.StdEncoding.EncodeToString(i.cert.Raw)), testSSO)
}

func (testIdP) GetSession(http.ResponseWriter, *http.Request, *saml.IdpAuthnRequest) *saml.Session {
	return &saml.Session{ID: "1", CreateTime: time.Now(), ExpireTime: time.Now().Add(time.Hour), Index: "1", NameID: "bob", UserEmail: "bob@example.test"}
}

type spProvider struct{ sp *saml.ServiceProvider }

func (p spProvider) GetServiceProvider(*http.Request, string) (*saml.EntityDescriptor, error) {
	return p.sp.Metadata(), nil
}

var formField = regexp.MustCompile(`name="(SAMLResponse|RelayState)" value="([^"]*)"`)

// signIn does a whole sign-in with the live middleware. It returns whether it opened a
// session, and whether the IdP encrypted its answer.
func (i testIdP) signIn(t *testing.T) (opened, encrypted bool) {
	t.Helper()
	mw := CurrentSamlMiddleware()
	if mw == nil {
		t.Fatal("SAML is closed")
	}
	start := httptest.NewRecorder()
	mw.HandleStartAuthFlow(start, httptest.NewRequest(http.MethodGet, "https://dsc.example.test/web/login/saml", nil))

	metadataURL, _ := url.Parse(i.entityID)
	idp := saml.IdentityProvider{Key: i.key, Certificate: i.cert, MetadataURL: *metadataURL,
		SSOURL:                  url.URL{Scheme: "https", Host: "idp.example.test", Path: "/sso"},
		ServiceProviderProvider: spProvider{&mw.ServiceProvider}, SessionProvider: i}
	page := httptest.NewRecorder()
	idp.ServeSSO(page, httptest.NewRequest(http.MethodGet, start.Header().Get("Location"), nil))
	form := url.Values{}
	for _, m := range formField.FindAllStringSubmatch(page.Body.String(), -1) {
		form.Set(m[1], html.UnescapeString(m[2]))
	}
	doc, err := base64.StdEncoding.DecodeString(form.Get("SAMLResponse"))
	if err != nil || len(doc) == 0 {
		t.Fatalf("the test IdP gave no answer: %d %s", page.Code, page.Body.String())
	}

	post := httptest.NewRequest(http.MethodPost, mw.ServiceProvider.AcsURL.String(), strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range start.Result().Cookies() {
		post.AddCookie(c)
	}
	end := httptest.NewRecorder()
	mw.ServeHTTP(end, post)
	for _, c := range end.Result().Cookies() {
		opened = opened || c.Name == "saml_session" && c.Value != ""
	}
	return opened, strings.Contains(string(doc), "EncryptedAssertion")
}

// A real sign-in, signed by the IdP: with the encryption when this server has a
// certificate, without it otherwise, and in each mode.
func TestSignIn(t *testing.T) {
	setIdP(t, idpUp)
	startupFile(t, "idp.xml", startupMetadata)
	for _, mode := range []string{config.SAMLMetadataHybrid, config.SAMLMetadataOnline, config.SAMLMetadataOffline} {
		for _, withCert := range []bool{true, false} {
			InstallSamlMiddleware(nil, "")
			cfg := startupConfig(t)
			cfg.SAML.IdpMetadataMode, cfg.SAML.IdpMetadataFile = mode, "idp.xml"
			if !withCert {
				cfg.SAML.SPKeyFile, cfg.SAML.SPCertFile = "", ""
			}
			if err := InitSamlMiddleware(t.Context(), cfg); err != nil {
				t.Fatal(err)
			}
			waitFor(t, "SAML opens", SamlActive)
			if opened, encrypted := startupProvider.signIn(t); !opened || encrypted != withCert {
				t.Errorf("%s, certificate %v: opened=%v encrypted=%v", mode, withCert, opened, encrypted)
			}
			if opened, _ := newTestIdP(startupIdP).signIn(t); opened {
				t.Errorf("%s: an answer signed by another key was accepted", mode)
			}
		}
	}
}

// The IdP changes its certificate: the sign-ins work after the renewal, without a restart.
func TestSignIn_NewCertificateOfTheIdP(t *testing.T) {
	renewed := newTestIdP(startupIdP)
	setIdP(t, func() (int, string, error) { return http.StatusOK, renewed.metadata(), nil })
	cfg := startupConfig(t)
	setup, err := prepareSaml(cfg)
	if err != nil {
		t.Fatal(err)
	}
	build := buildFrom(t, setup, startupMetadata, SamlSourceCopy)
	installSaml(build.Middleware, build.Issuer, build.metadata)
	if opened, _ := renewed.signIn(t); opened {
		t.Fatal("the new certificate is not known yet")
	}
	next, err := setup.renew(t.Context(), build.metadata)
	if err != nil {
		t.Fatal(err)
	}
	installSaml(next.Middleware, next.Issuer, next.metadata)
	if opened, _ := renewed.signIn(t); !opened {
		t.Fatal("the sign-in must work with the new certificate")
	}
}

func buildFrom(t *testing.T, setup *samlSetup, doc, source string) *SamlBuild {
	t.Helper()
	entity, err := samlsp.ParseMetadata([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := samlMetadata{entity: entity, source: source, at: time.Now(), url: setup.cfg.SAML.IdpMetadataURL, raw: []byte(doc)}.checked(0)
	if err != nil {
		t.Fatal(err)
	}
	build, err := setup.build(metadata)
	if err != nil {
		t.Fatal(err)
	}
	return build
}

// Metadata that nobody could sign in with, or that comes from another IdP, never replaces
// the current one, nor its local copy.
func TestFollowSamlMetadata_KeepsTheGoodMetadata(t *testing.T) {
	good := base64.StdEncoding.EncodeToString(startupProvider.cert.Raw)
	for name, bad := range map[string]string{
		"no certificate":             metadataWith(startupIdP, "", testSSO),
		"only an encryption one":     metadataWith(startupIdP, keyDescriptor("encryption", good), testSSO),
		"one certificate unreadable": metadataWith(startupIdP, keyDescriptor("signing", good)+keyDescriptor("signing", "bm90IGEgY2VydA=="), testSSO),
		"no sign-in address":         metadataWith(startupIdP, keyDescriptor("signing", good), ""),
		"no entityID":                metadataWith("", keyDescriptor("signing", good), testSSO),
		"a service provider":         `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="` + startupIdP + `"><SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/></EntityDescriptor>`,
		"another IdP":                newTestIdP("https://other.example.test/entity").metadata(),
	} {
		t.Run(name, func(t *testing.T) {
			var calls atomic.Int32
			setIdP(t, func() (int, string, error) { calls.Add(1); return http.StatusOK, bad, nil })
			cfg := startupConfig(t)
			c := samlMetadataCopy{URL: cfg.SAML.IdpMetadataURL, FetchedAt: time.Now().Add(-time.Hour), Metadata: startupMetadata}
			if err := writeSamlMetadataCopy(c); err != nil {
				t.Fatal(err)
			}
			metadata, err := loadSamlCopy(cfg)
			if err != nil {
				t.Fatal(err)
			}
			setup, err := prepareSaml(cfg)
			if err != nil {
				t.Fatal(err)
			}
			build, err := setup.build(metadata)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			installs := installSaml(build.Middleware, build.Issuer, metadata)
			done := make(chan struct{})
			go func() {
				defer close(done)
				followSamlMetadata(ctx, setup, installs, metadata, true, 50*time.Microsecond, true)
			}()
			waitFor(t, "two attempts", func() bool { return calls.Load() >= 2 })
			cancel()
			<-done
			if samlInstalls() != installs {
				t.Error("the bad metadata was installed")
			}
			if opened, _ := startupProvider.signIn(t); !opened {
				t.Error("the sign-ins must go on")
			}
			if _, at, err := readSamlMetadataCopy(c.URL); err != nil || !at.Equal(c.FetchedAt) {
				t.Errorf("the local copy changed: %v %v", at, err)
			}
		})
	}
}

// The end date is read at each use: a late background task does not keep SAML open.
func TestCurrentSamlMiddleware_ExpiredWithoutTheBackground(t *testing.T) {
	resetSamlRuntime(t)
	installSaml(activeTestMiddleware(t), startupIdP, samlMetadata{expires: time.Now().Add(-time.Second)})
	if SamlActive() || CurrentSamlMetadataStatus(config.SAMLConfig{}).Active {
		t.Error("the metadata expired: SAML must be closed")
	}
}

// Another configuration was saved while the metadata was downloaded: its local copy stays.
func TestKeepCopy_AfterAnotherInstall(t *testing.T) {
	setIdP(t, idpUp)
	installs := samlInstalls()
	m := samlMetadata{source: SamlSourceURL, url: "https://old.example.test", at: time.Now(), raw: []byte(startupMetadata)}
	InstallSamlMiddleware(nil, "")
	m.keepCopy(config.SAMLMetadataHybrid, installs)
	if _, _, err := readSamlMetadataCopy(m.url); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the copy of the old configuration was written: %v", err)
	}
	m.keepCopy(config.SAMLMetadataHybrid, samlInstalls())
	if _, _, err := readSamlMetadataCopy(m.url); err != nil {
		t.Fatal(err)
	}
}

// A change of the clock never makes a wait longer.
func TestSamlWaitLeft(t *testing.T) {
	const m = time.Minute
	for _, tc := range []struct {
		name                         string
		wait, passed, untilEnd, want time.Duration
	}{
		{"normal", 10 * m, 4 * m, 6 * m, 6 * m},
		{"clock set back by 2 h", m, m, 2 * time.Hour, 0},
		{"clock set back, not over", 10 * m, 4 * m, 2 * time.Hour, 6 * m},
		{"clock moved forward", 60 * m, m, -m, -m},
		{"machine that slept", 60 * m, m, -30 * m, -30 * m},
	} {
		if got := samlWaitLeft(tc.wait, tc.passed, tc.untilEnd); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// Even without any wait, a change of the configuration or the end of the server is seen.
func TestWaitSaml_NoWait(t *testing.T) {
	resetSamlRuntime(t)
	installs := samlInstalls()
	if !waitSaml(t.Context(), 0, time.Minute, installs) {
		t.Error("nothing changed: want true")
	}
	if waitSaml(t.Context(), 0, time.Minute, installs+1) {
		t.Error("another configuration: want false")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if waitSaml(ctx, 0, time.Minute, installs) {
		t.Error("the server stops: want false")
	}
}

// The server knows which IdP to expect even when the dates of the local copy refuse it, at
// startup and after a missing SP file comes back.
func TestRefusedCopy_StillNamesTheIdP(t *testing.T) {
	other := newTestIdP("https://other.example.test/entity")
	for name, at := range map[string]time.Time{
		"too old":       time.Now().Add(-8 * 24 * time.Hour),
		"in the future": time.Now().Add(48 * time.Hour),
	} {
		for _, spFileBack := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				var calls atomic.Int32
				setIdP(t, func() (int, string, error) { calls.Add(1); return http.StatusOK, other.metadata(), nil })
				cfg := startupConfig(t)
				cfg.SAML.IdpMetadataMaxAgeDays = 7
				if err := writeSamlMetadataCopy(samlMetadataCopy{URL: cfg.SAML.IdpMetadataURL, FetchedAt: at, Metadata: startupMetadata}); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(context.Background())
				installs := samlInstalls()
				done := make(chan struct{})
				go func() {
					defer close(done)
					if spFileBack {
						waitForSPKeyPair(ctx, cfg, installs, time.Millisecond)
						return
					}
					setup, err := prepareSaml(cfg)
					if err != nil {
						t.Error(err)
						return
					}
					_, closed, _ := setup.fromCopy()
					followSamlMetadata(ctx, setup, installs, closed, false, time.Millisecond, true)
				}()
				waitFor(t, "two attempts", func() bool { return calls.Load() >= 2 })
				cancel()
				<-done
				if SamlActive() {
					t.Error("another IdP was accepted without an administrator")
				}
			})
		}
	}
}

// The clock was wrong at startup and the copy looked too old: it is used once the clock is
// right, even when the IdP is down.
func TestFollowSamlMetadata_TriesTheCopyAgain(t *testing.T) {
	setIdP(t, idpDown)
	cfg := startupConfig(t)
	cfg.SAML.IdpMetadataMaxAgeDays = 7
	c := samlMetadataCopy{URL: cfg.SAML.IdpMetadataURL, FetchedAt: time.Now().Add(-8 * 24 * time.Hour), Metadata: startupMetadata}
	if err := writeSamlMetadataCopy(c); err != nil {
		t.Fatal(err)
	}
	setup, err := prepareSaml(cfg)
	if err != nil {
		t.Fatal(err)
	}
	build, closed, err := setup.fromCopy()
	if build != nil || err == nil || closed.entity == nil {
		t.Fatalf("the copy must be refused, and name the IdP: %v", err)
	}
	follow(t, cfg, installSaml(nil, "", closed), closed, false)
	time.Sleep(30 * time.Millisecond)
	if SamlActive() {
		t.Fatal("the copy is too old: SAML must stay closed")
	}
	c.FetchedAt = time.Now().Add(-time.Hour) // the same as a clock that goes back
	if err := writeSamlMetadataCopy(c); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "SAML opens with the copy", SamlActive)
}

// The background work started with SAML open ends with the server.
func TestInitSamlMiddleware_BackgroundEndsWithTheServer(t *testing.T) {
	setIdP(t, idpUp)
	cfg := startupConfig(t)
	cfg.SAML.IdpMetadataMode = config.SAMLMetadataOnline
	ctx, cancel := context.WithCancel(context.Background())
	if err := InitSamlMiddleware(ctx, cfg); err != nil || !SamlActive() {
		t.Fatalf("open=%v err=%v", SamlActive(), err)
	}
	cancel()
	ended := make(chan struct{})
	go func() { samlBackground.Wait(); close(ended) }()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the background work goes on after the shutdown")
	}
}

func TestLoadSamlMetadata_TooLarge(t *testing.T) {
	large := startupMetadata + strings.Repeat(" ", maxSamlMetadataSize)
	setIdP(t, func() (int, string, error) { return http.StatusOK, large, nil })
	startupFile(t, "idp.xml", large)
	for _, mode := range []string{config.SAMLMetadataOnline, config.SAMLMetadataOffline} {
		cfg := startupConfig(t)
		cfg.SAML.IdpMetadataMode, cfg.SAML.IdpMetadataFile = mode, "idp.xml"
		if _, err := BuildSaml(cfg); err == nil || !strings.Contains(err.Error(), "larger than") {
			t.Errorf("%s: %v, want a refusal of the size", mode, err)
		}
	}
}

// The other modes delete the copy of the hybrid mode: nobody renews it any more, and it
// would name an IdP that is no longer the right one if the hybrid mode came back.
func TestSamlCopyIsDeletedOutsideTheHybridMode(t *testing.T) {
	for mode, source := range map[string]string{config.SAMLMetadataOnline: SamlSourceURL, config.SAMLMetadataOffline: SamlSourceFile} {
		cfg := startupConfig(t)
		c := samlMetadataCopy{URL: cfg.SAML.IdpMetadataURL, FetchedAt: time.Now(), Metadata: startupMetadata}
		if err := writeSamlMetadataCopy(c); err != nil {
			t.Fatal(err)
		}
		m := samlMetadata{source: source}
		m.keepCopy(mode, samlInstalls()-1)
		if _, _, err := readSamlMetadataCopy(c.URL); err != nil {
			t.Errorf("%s: an old configuration deleted the copy: %v", mode, err)
		}
		m.keepCopy(mode, samlInstalls())
		if _, _, err := readSamlMetadataCopy(c.URL); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: the copy is still there: %v", mode, err)
		}
		m.keepCopy(mode, samlInstalls()) // nothing to delete
	}
}
