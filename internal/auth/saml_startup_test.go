package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crewjam/saml"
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
	// The local copy of the metadata is kept next to config.json.
	t.Setenv("DSC_CONFIG", filepath.Join(t.TempDir(), "config.json"))
	prev := samlMetadataTransport
	samlMetadataTransport = f
	// The context of the test ended: so does the background work.
	t.Cleanup(func() { samlBackground.Wait(); samlMetadataTransport = prev })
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

// waitFor waits until cond is true.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !cond(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timeout: %s", what)
		}
	}
}

// follow starts the background work with short intervals. It ends with the test, or when
// the returned function is called.
func follow(t *testing.T, cfg *config.AppConfig, installs uint64, current samlMetadata) (stop func()) {
	t.Helper()
	setup, err := prepareSaml(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		followSamlMetadata(ctx, setup, installs, current, 5*time.Millisecond, false)
	}()
	stop = func() { cancel(); <-done }
	t.Cleanup(stop)
	return stop
}

// followEnds runs the background work, which must stop by itself.
func followEnds(t *testing.T, cfg *config.AppConfig, installs uint64, current samlMetadata) {
	t.Helper()
	setup, err := prepareSaml(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	followSamlMetadata(ctx, setup, installs, current, time.Millisecond, false)
	if ctx.Err() != nil {
		t.Fatal("the background work goes on although the configuration changed")
	}
}

func startupFile(t *testing.T, name, content string) string {
	t.Helper()
	dir, err := samlConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestInitSamlMiddleware_IdPAnswers(t *testing.T) {
	setIdP(t, func() (int, string, error) { return http.StatusOK, startupMetadata, nil })
	for _, mode := range []string{config.SAMLMetadataHybrid, config.SAMLMetadataOnline} {
		InstallSamlMiddleware(nil, "")
		cfg := startupConfig(t)
		cfg.SAML.IdpMetadataMode = mode
		if err := InitSamlMiddleware(t.Context(), cfg); err != nil {
			t.Fatalf("InitSamlMiddleware: %v", err)
		}
		waitFor(t, mode+": SAML opens", SamlActive)
		if SamlIdPIssuer() != startupIdP {
			t.Fatalf("issuer=%q", SamlIdPIssuer())
		}
		_, _, err := readSamlMetadataCopy(cfg.SAML.IdpMetadataURL)
		if mode == config.SAMLMetadataHybrid {
			waitFor(t, "the local copy", func() bool { _, _, err = readSamlMetadataCopy(cfg.SAML.IdpMetadataURL); return err == nil })
			if err := os.Remove(startupFile(t, samlMetadataCopyName, "")); err != nil {
				t.Fatal(err)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the online mode must not keep a copy: %v", err)
		}
	}
}

// The hybrid mode never waits for the IdP: SAML is open at once with the copy.
func TestInitSamlMiddleware_HybridDoesNotWait(t *testing.T) {
	wait := make(chan struct{})
	release := sync.OnceFunc(func() { close(wait) })
	setIdP(t, func() (int, string, error) { <-wait; return idpUp() })
	t.Cleanup(release)
	cfg := startupConfig(t)
	old := time.Now().Add(-48 * time.Hour)
	if err := writeSamlMetadataCopy(samlMetadataCopy{URL: cfg.SAML.IdpMetadataURL, FetchedAt: old, Metadata: startupMetadata}); err != nil {
		t.Fatal(err)
	}
	if err := InitSamlMiddleware(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	if s := CurrentSamlMetadataStatus(cfg.SAML); !s.Active || s.Source != SamlSourceCopy || s.Mode != config.SAMLMetadataHybrid {
		t.Fatalf("status before the answer of the IdP: %+v", s)
	}
	release()
	waitFor(t, "the metadata of the IdP replaces the copy", func() bool { return CurrentSamlMetadataStatus(cfg.SAML).Source == SamlSourceURL })
	waitFor(t, "the copy is renewed", func() bool {
		_, at, err := readSamlMetadataCopy(cfg.SAML.IdpMetadataURL)
		return err == nil && at.After(old.Add(time.Hour))
	})
}

// The online mode ignores a copy left by the hybrid mode.
func TestInitSamlMiddleware_OnlineIgnoresTheLocalCopy(t *testing.T) {
	setIdP(t, idpDown)
	cfg := startupConfig(t)
	cfg.SAML.IdpMetadataMode = config.SAMLMetadataOnline
	if err := writeSamlMetadataCopy(samlMetadataCopy{URL: cfg.SAML.IdpMetadataURL, FetchedAt: time.Now(), Metadata: startupMetadata}); err != nil {
		t.Fatal(err)
	}
	if err := InitSamlMiddleware(t.Context(), cfg); err != nil {
		t.Fatalf("the server must start: %v", err)
	}
	if SamlActive() {
		t.Fatal("SAML must stay closed until the IdP answers")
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
		"metadata over http": func(c *config.SAMLConfig) { c.IdpMetadataURL = "http://idp.example.test/metadata.xml" },
		"no metadata url":    func(c *config.SAMLConfig) { c.IdpMetadataURL = "" },
		"unknown mode":       func(c *config.SAMLConfig) { c.IdpMetadataMode = "other" },
		"invalid entity id":  func(c *config.SAMLConfig) { c.EntityID = "https://[::1" },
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

// Without the key or the certificate of this server, the server starts with SAML closed.
func TestInitSamlMiddleware_NoSPKeyPair(t *testing.T) {
	for name, change := range map[string]func(c *config.SAMLConfig){
		"missing key":         func(c *config.SAMLConfig) { c.SPKeyFile += ".missing" },
		"missing certificate": func(c *config.SAMLConfig) { c.SPCertFile += ".missing" },
		"only the key":        func(c *config.SAMLConfig) { c.SPCertFile = "" },
		"only the cert":       func(c *config.SAMLConfig) { c.SPKeyFile = "" },
		"not a certificate":   func(c *config.SAMLConfig) { c.SPCertFile = c.SPKeyFile },
	} {
		t.Run(name, func(t *testing.T) {
			setIdP(t, idpUp)
			cfg := startupConfig(t)
			change(&cfg.SAML)
			if err := InitSamlMiddleware(t.Context(), cfg); err != nil {
				t.Fatalf("the server must start: %v", err)
			}
			if s := CurrentSamlMetadataStatus(cfg.SAML); !s.Enabled || s.Active || s.SPCertificate.Active || s.SPCertificate.DaysRemaining != 0 {
				t.Errorf("status: %+v", s)
			}
			if _, err := BuildSaml(cfg); err == nil {
				t.Error("save: want a refusal")
			}
		})
	}
}

// Without any SP setting, SAML works: the IdP just cannot encrypt its answers.
func TestInitSamlMiddleware_SPCertificateIsOptional(t *testing.T) {
	setIdP(t, idpUp)
	cfg := startupConfig(t)
	cfg.SAML.SPKeyFile, cfg.SAML.SPCertFile = "", ""
	cfg.SAML.IdpMetadataMode = config.SAMLMetadataOnline
	if err := InitSamlMiddleware(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	if s := CurrentSamlMetadataStatus(cfg.SAML); !s.Active || s.SPCertificate.Active {
		t.Fatalf("status: %+v", s)
	}
	mw := CurrentSamlMiddleware()
	rec := httptest.NewRecorder()
	mw.HandleStartAuthFlow(rec, httptest.NewRequest(http.MethodGet, "https://dsc.example.test/web/login/saml", nil))
	if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), "https://idp.example.test/sso?") {
		t.Errorf("start of a sign-in: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	for _, d := range mw.ServiceProvider.Metadata().SPSSODescriptors {
		if len(d.KeyDescriptors) != 0 {
			t.Errorf("the metadata gives a certificate that does not exist: %+v", d.KeyDescriptors)
		}
	}
}

func TestHasEncryptedAssertion(t *testing.T) {
	doc := func(assertion string) string {
		return base64.StdEncoding.EncodeToString([]byte(`<p:Response xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:a="urn:oasis:names:tc:SAML:2.0:assertion"><a:Issuer>i</a:Issuer>` + assertion + `</p:Response>`))
	}
	for response, want := range map[string]bool{
		doc(`<a:EncryptedAssertion/>`):                            true,
		doc(`<a:Assertion/>`):                                     false,
		doc(`<a:Assertion><a:EncryptedAssertion/></a:Assertion>`): false,
		doc(`<EncryptedAssertion/>`):                              false,
		"not base64":                                              false,
		"":                                                        false,
	} {
		if got := hasEncryptedAssertion(response); got != want {
			t.Errorf("%q: %v, want %v", response, got, want)
		}
	}
}

// Anybody can post an answer: one that opens no session changes nothing.
func TestServeSaml_IgnoresARefusedAnswer(t *testing.T) {
	setIdP(t, idpUp)
	samlEncryption.Store(nil)
	t.Cleanup(func() { samlEncryption.Store(nil) })
	build, err := BuildSaml(startupConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString([]byte(`<p:Response xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:a="urn:oasis:names:tc:SAML:2.0:assertion"><a:EncryptedAssertion/></p:Response>`))}}
	r := httptest.NewRequest(http.MethodPost, build.Middleware.ServiceProvider.AcsURL.String(), strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	ServeSaml(build.Middleware, w, r)
	if w.Code < 400 || samlEncryption.Load() != nil {
		t.Errorf("status %d, encrypted=%v", w.Code, samlEncryption.Load())
	}
}

func TestOpensSamlSession(t *testing.T) {
	for cookie, want := range map[string]bool{
		"saml_session=abc; Path=/": true, "saml_session=; Max-Age=0": false, "saml_abc=x": false,
	} {
		if got := opensSamlSession(http.Header{"Set-Cookie": {cookie}}); got != want {
			t.Errorf("%s: %v", cookie, got)
		}
	}
}

// SAML opens without a restart once the missing file is back.
func TestWaitForSPKeyPair(t *testing.T) {
	setIdP(t, idpUp)
	cfg := startupConfig(t)
	key := cfg.SAML.SPKeyFile
	if err := os.Rename(key, key+".away"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	installs := samlInstalls()
	go func() { defer close(done); waitForSPKeyPair(ctx, cfg, installs, 5*time.Millisecond) }()
	t.Cleanup(func() { cancel(); <-done })
	time.Sleep(30 * time.Millisecond)
	if SamlActive() {
		t.Fatal("SAML must stay closed without the key")
	}
	if err := os.Rename(key+".away", key); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "SAML opens", SamlActive)
	if !CurrentSamlMetadataStatus(cfg.SAML).SPCertificate.Active {
		t.Error("the certificate of the server must be in use")
	}
}

func TestFollowSamlMetadata_InstallsOnceTheIdPAnswers(t *testing.T) {
	var calls atomic.Int32
	setIdP(t, func() (int, string, error) {
		if calls.Add(1) < 3 {
			return idpDown()
		}
		return http.StatusOK, startupMetadata, nil
	})
	follow(t, startupConfig(t), samlInstalls(), samlMetadata{})
	waitFor(t, "SAML opens", SamlActive)
	if calls.Load() != 3 || SamlIdPIssuer() != startupIdP {
		t.Fatalf("calls=%d issuer=%q", calls.Load(), SamlIdPIssuer())
	}
}

// A change made by an administrator during a download wins over it.
func TestFollowSamlMetadata_KeepsAChangeOfTheConfiguration(t *testing.T) {
	var chosen *samlsp.Middleware
	issuer := ""
	setIdP(t, func() (int, string, error) {
		InstallSamlMiddleware(chosen, issuer)
		return http.StatusOK, startupMetadata, nil
	})
	cfg := startupConfig(t)

	followEnds(t, cfg, samlInstalls(), samlMetadata{})
	if SamlActive() {
		t.Fatal("SAML was disabled meanwhile: it must stay disabled")
	}
	if _, _, err := readSamlMetadataCopy(cfg.SAML.IdpMetadataURL); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("metadata that is not installed must not be kept: %v", err)
	}

	chosen, issuer = activeTestMiddleware(t), "https://other.example.test"
	followEnds(t, cfg, samlInstalls(), samlMetadata{})
	if CurrentSamlMiddleware() != chosen || SamlIdPIssuer() != issuer {
		t.Fatalf("issuer = %q, want the one of the new configuration", SamlIdPIssuer())
	}
}

func TestFollowSamlMetadata_StopsWithTheServer(t *testing.T) {
	setIdP(t, idpDown)
	stop := follow(t, startupConfig(t), samlInstalls(), samlMetadata{})
	time.Sleep(20 * time.Millisecond)
	stopped := make(chan struct{})
	go func() { stop(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("the retries go on after the shutdown")
	}
}

func idpUp() (int, string, error) { return http.StatusOK, startupMetadata, nil }

// The metadata of the last start is used when the IdP is down, whatever its age.
func TestInitSamlMiddleware_UsesTheLocalCopy(t *testing.T) {
	var up atomic.Bool
	up.Store(true)
	setIdP(t, func() (int, string, error) {
		if up.Load() {
			return idpUp()
		}
		return idpDown()
	})
	cfg := startupConfig(t)
	if err := InitSamlMiddleware(t.Context(), cfg); err != nil {
		t.Fatalf("first start: %v", err)
	}
	c := samlMetadataCopy{URL: cfg.SAML.IdpMetadataURL, FetchedAt: time.Now().AddDate(-2, 0, 0), Metadata: startupMetadata}
	waitFor(t, "the first start keeps a copy", func() bool {
		_, at, err := readSamlMetadataCopy(c.URL)
		return err == nil && time.Since(at) < time.Minute
	})
	if err := writeSamlMetadataCopy(c); err != nil {
		t.Fatal(err)
	}

	InstallSamlMiddleware(nil, "")
	up.Store(false)
	if err := InitSamlMiddleware(t.Context(), cfg); err != nil {
		t.Fatalf("start with the IdP down: %v", err)
	}
	if !SamlActive() || SamlIdPIssuer() != startupIdP {
		t.Fatalf("active=%v issuer=%q, want the local copy", SamlActive(), SamlIdPIssuer())
	}
	if _, at, err := readSamlMetadataCopy(c.URL); err != nil || !at.Equal(c.FetchedAt) {
		t.Fatalf("the date of the copy changed without a download: %v, %v", at, err)
	}

	// The copy of one IdP is never used for another one.
	other := *cfg
	other.SAML.IdpMetadataURL = "https://other.example.test/metadata.xml"
	InstallSamlMiddleware(nil, "")
	if err := InitSamlMiddleware(t.Context(), &other); err != nil {
		t.Fatal(err)
	}
	if SamlActive() {
		t.Fatal("the copy comes from another IdP: SAML must stay closed")
	}
}

func TestInitSamlMiddleware_DamagedLocalCopy(t *testing.T) {
	setIdP(t, idpDown)
	path, err := samlConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, samlMetadataCopyName), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := InitSamlMiddleware(t.Context(), startupConfig(t)); err != nil {
		t.Fatalf("the server must start: %v", err)
	}
	if SamlActive() {
		t.Fatal("SAML sign-in must stay closed")
	}
}

// The offline mode never contacts the IdP, and checks nothing at startup: the server
// starts in every case, and the end date given by the IdP is only reported.
func TestInitSamlMiddleware_Offline(t *testing.T) {
	setIdP(t, func() (int, string, error) {
		t.Error("the IdP must not be contacted")
		return idpDown()
	})
	path := startupFile(t, "idp.xml", startupMetadata)
	startupFile(t, "expired.xml", metadataValidTo(time.Now().Add(-time.Hour)))
	startupFile(t, "secret.txt", "top-secret")
	for _, tc := range []struct {
		name, mode, file, url string
		ok                    bool
	}{
		{"relative path, no url", "", "idp.xml", "", true},
		{"absolute path", "", path, "", true},
		{"the url is not used", "offline", "idp.xml", "https://idp.example.test/metadata.xml", true},
		{"end date over", "offline", "expired.xml", "", true},
		{"missing file", "offline", "missing.xml", "", false},
		{"no file", "offline", "", "", false},
		{"not metadata", "offline", "secret.txt", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			InstallSamlMiddleware(nil, "")
			cfg := startupConfig(t)
			cfg.SAML.IdpMetadataMode, cfg.SAML.IdpMetadataFile, cfg.SAML.IdpMetadataURL = tc.mode, tc.file, tc.url
			if err := InitSamlMiddleware(t.Context(), cfg); err != nil {
				t.Fatalf("the server must start: %v", err)
			}
			if s := CurrentSamlMetadataStatus(cfg.SAML); s.Active != tc.ok || s.ExpiresAt != nil || s.Mode != "offline" {
				t.Fatalf("status: %+v", s)
			}
			_, err := BuildSaml(cfg)
			if (err == nil) != tc.ok {
				t.Fatalf("save: %v, want ok=%v", err, tc.ok)
			}
			if err != nil && strings.Contains(err.Error(), "top-secret") {
				t.Fatal("the error quotes the content of the file")
			}
		})
	}
}

func metadataValidTo(end time.Time) string {
	return strings.Replace(startupMetadata, "entityID=", `validUntil="`+end.UTC().Format(time.RFC3339)+`" entityID=`, 1)
}

// The local copy is refused after the validity given by the IdP, or after the age chosen
// by the administrator. Without either, it has no limit.
func TestInitSamlMiddleware_ExpiredLocalCopy(t *testing.T) {
	day := 24 * time.Hour
	for _, tc := range []struct {
		name     string
		metadata string
		age      time.Duration
		maxDays  int
		active   bool
	}{
		{"no limit", startupMetadata, 900 * day, 0, true},
		{"still valid", metadataValidTo(time.Now().Add(day)), day, 0, true},
		{"validity over", metadataValidTo(time.Now().Add(-day)), 2 * day, 0, false},
		{"younger than the limit", startupMetadata, 6 * day, 7, true},
		{"older than the limit", startupMetadata, 8 * day, 7, false},
		{"the limit does not extend the validity", metadataValidTo(time.Now().Add(-day)), 2 * day, 7, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setIdP(t, idpDown)
			cfg := startupConfig(t)
			cfg.SAML.IdpMetadataMaxAgeDays = tc.maxDays
			c := samlMetadataCopy{URL: cfg.SAML.IdpMetadataURL, FetchedAt: time.Now().Add(-tc.age), Metadata: tc.metadata}
			if err := writeSamlMetadataCopy(c); err != nil {
				t.Fatal(err)
			}
			// The server starts in every case: the nodes do not use SAML.
			if err := InitSamlMiddleware(t.Context(), cfg); err != nil {
				t.Fatal(err)
			}
			if SamlActive() != tc.active {
				t.Fatalf("active = %v, want %v", SamlActive(), tc.active)
			}
		})
	}
}

// Metadata that expires while the server runs closes SAML, and new metadata opens it.
func TestFollowSamlMetadata_Expiry(t *testing.T) {
	for _, source := range []string{SamlSourceURL, SamlSourceCopy} {
		t.Run(source, func(t *testing.T) {
			var up atomic.Bool
			renewed := metadataValidTo(time.Now().Add(48 * time.Hour))
			setIdP(t, func() (int, string, error) {
				if up.Load() {
					return http.StatusOK, renewed, nil
				}
				return idpDown()
			})
			cfg := startupConfig(t)
			setup, err := prepareSaml(cfg)
			if err != nil {
				t.Fatal(err)
			}
			entity, err := samlsp.ParseMetadata([]byte(metadataValidTo(time.Now().Add(2 * time.Second))))
			if err != nil {
				t.Fatal(err)
			}
			metadata, err := samlMetadata{entity: entity, source: source, at: time.Now()}.checked(0)
			if err != nil {
				t.Fatal(err)
			}
			build, err := setup.build(metadata)
			if err != nil {
				t.Fatal(err)
			}
			follow(t, cfg, installSaml(build.Middleware, build.Issuer, metadata), metadata)
			status := CurrentSamlMetadataStatus(cfg.SAML)
			if !status.Active || status.Source != source || status.ExpiresAt == nil || !status.ValidUntil.Equal(*status.ExpiresAt) {
				t.Fatalf("status before the end: %+v", status)
			}
			waitFor(t, "SAML closes at the end date", func() bool { return !SamlActive() })
			if time.Now().Before(*status.ExpiresAt) {
				t.Error("SAML closed before the end date")
			}
			if after := CurrentSamlMetadataStatus(cfg.SAML); after.Active || after.Source != source || after.ExpiresAt == nil {
				t.Errorf("status after the end: %+v", after)
			}
			up.Store(true)
			waitFor(t, "SAML opens again", SamlActive)
		})
	}
}

// Metadata is renewed before its end date: SAML never closes.
func TestFollowSamlMetadata_RenewsBeforeTheEnd(t *testing.T) {
	renewed := metadataValidTo(time.Now().Add(time.Hour))
	setIdP(t, func() (int, string, error) { return http.StatusOK, renewed, nil })
	cfg := startupConfig(t)
	first := samlMetadata{entity: &saml.EntityDescriptor{}, source: SamlSourceURL, expires: time.Now().Add(2 * time.Second)}
	follow(t, cfg, installSaml(activeTestMiddleware(t), startupIdP, first), first)
	waitFor(t, "the new end date", func() bool {
		if !SamlActive() {
			t.Fatal("SAML closed although the IdP answers")
		}
		return CurrentSamlMetadataStatus(cfg.SAML).ExpiresAt.After(first.expires)
	})
}

// A change of the configuration ends the watch: the old end date closes nothing.
func TestFollowSamlMetadata_ExpiryKeepsAChangeOfTheConfiguration(t *testing.T) {
	setIdP(t, idpDown)
	past := samlMetadata{entity: &saml.EntityDescriptor{}, source: SamlSourceURL, expires: time.Now().Add(20 * time.Millisecond)}
	installs := installSaml(activeTestMiddleware(t), startupIdP, past)
	InstallSamlMiddleware(activeTestMiddleware(t), startupIdP)
	followEnds(t, startupConfig(t), installs, past)
	if !SamlActive() {
		t.Fatal("the configuration changed meanwhile: SAML must stay open")
	}
}

// Metadata of the IdP that is already out of date never opens SAML, and the server
// starts. An administrator who saves such a configuration gets an error.
func TestInitSamlMiddleware_ExpiredMetadata(t *testing.T) {
	expired := metadataValidTo(time.Now().Add(-time.Hour))
	setIdP(t, func() (int, string, error) { return http.StatusOK, expired, nil })
	cfg := startupConfig(t)
	cfg.SAML.IdpMetadataMode = config.SAMLMetadataOnline
	if err := InitSamlMiddleware(t.Context(), cfg); err != nil {
		t.Fatalf("the server must start: %v", err)
	}
	if s := CurrentSamlMetadataStatus(cfg.SAML); s.Active || s.Source != SamlSourceURL || s.ExpiresAt == nil {
		t.Errorf("status: %+v", s)
	}
	if _, err := BuildSaml(cfg); !errors.Is(err, ErrSamlMetadataUnavailable) || !strings.Contains(err.Error(), "expired") {
		t.Errorf("save: %v, want a refusal that names the end date", err)
	}
}

func TestSamlMetadata_NextCheck(t *testing.T) {
	in := func(d time.Duration) time.Time { return time.Now().Add(d) }
	const day = 24 * time.Hour
	for _, tc := range []struct {
		name     string
		m        samlMetadata
		failed   bool
		min, max time.Duration
	}{
		{"no end: every day", samlMetadata{source: SamlSourceURL}, false, day, day},
		{"the last download failed", samlMetadata{source: SamlSourceURL}, true, time.Hour, time.Hour},
		{"copy", samlMetadata{source: SamlSourceCopy}, false, time.Hour, time.Hour},
		{"far end", samlMetadata{source: SamlSourceURL, expires: in(8000 * day)}, false, day, day},
		{"near end", samlMetadata{source: SamlSourceURL, expires: in(10 * time.Hour)}, false, 4 * time.Hour, 5 * time.Hour},
		{"last minute", samlMetadata{source: SamlSourceCopy, expires: in(30 * time.Second)}, false, 20 * time.Second, 30 * time.Second},
		{"over", samlMetadata{source: SamlSourceURL, expires: in(-time.Hour)}, false, 0, 0},
	} {
		if wait := tc.m.nextCheck(time.Minute, tc.failed); wait < tc.min || wait > tc.max {
			t.Errorf("%s: %v", tc.name, wait)
		}
	}
}

func TestSamlMetadataStatus_IdPDaysRemaining(t *testing.T) {
	for _, tc := range []struct {
		days []int
		want int
		ok   bool
	}{{nil, 0, false}, {[]int{-5}, -5, true}, {[]int{-5, 400, 12}, 400, true}} {
		var s SamlMetadataStatus
		for _, d := range tc.days {
			s.SigningCertificates = append(s.SigningCertificates, SamlCertificate{DaysRemaining: d})
		}
		if got, ok := s.IdPDaysRemaining(); got != tc.want || ok != tc.ok {
			t.Errorf("%v: %d, %v", tc.days, got, ok)
		}
	}
}

func TestDescribeCertificate_DaysRemaining(t *testing.T) {
	now := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	for left, want := range map[time.Duration]int{
		30 * 24 * time.Hour: 30, 25 * time.Hour: 1, 23 * time.Hour: 0, 0: 0, -time.Hour: -1, -25 * time.Hour: -2,
	} {
		if got := describeCertificate(&x509.Certificate{NotAfter: now.Add(left)}, now).DaysRemaining; got != want {
			t.Errorf("%v before the end: %d, want %d", left, got, want)
		}
	}
}

// The certificate of this server is given even when SAML waits for the IdP.
func TestCurrentSamlMetadataStatus_SPCertificate(t *testing.T) {
	for name, idp := range map[string]idpFunc{"open": idpUp, "closed": idpDown} {
		t.Run(name, func(t *testing.T) {
			setIdP(t, idp)
			cfg := startupConfig(t)
			cfg.SAML.IdpMetadataMode = config.SAMLMetadataOnline
			if err := InitSamlMiddleware(t.Context(), cfg); err != nil {
				t.Fatal(err)
			}
			s := CurrentSamlMetadataStatus(cfg.SAML)
			if s.Active != (name == "open") || !s.SPCertificate.Active || s.SPCertificate.Subject != "CN=sp" {
				t.Errorf("status: %+v", s)
			}
		})
	}
}

// The API gives the signing certificates of the IdP, not the encryption ones.
func TestCurrentSamlMetadataStatus_SigningCertificates(t *testing.T) {
	setIdP(t, idpDown)
	pemBytes, err := os.ReadFile(startupConfig(t).SAML.SPCertFile)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(pemBytes)
	b64 := base64.StdEncoding.EncodeToString(block.Bytes)
	key := func(use, data string) string {
		return `<KeyDescriptor` + use + `><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>` + data + `</X509Certificate></X509Data></KeyInfo></KeyDescriptor>`
	}
	doc := strings.Replace(startupMetadata, "<SingleSignOnService",
		key(` use="signing"`, b64[:40]+"\n  "+b64[40:])+key(` use="encryption"`, b64)+key(` use="signing"`, "bm90IGEgY2VydA==")+"<SingleSignOnService", 1)
	entity, err := samlsp.ParseMetadata([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := samlMetadata{entity: entity, source: SamlSourceFile}.checked(0)
	if err != nil {
		t.Fatal(err)
	}
	installSaml(activeTestMiddleware(t), startupIdP, metadata)
	certs := CurrentSamlMetadataStatus(config.SAMLConfig{}).SigningCertificates
	if len(certs) != 1 {
		t.Fatalf("%d certificates, want 1: %+v", len(certs), certs)
	}
	if c := certs[0]; c.Subject != "CN=sp" || len(c.Thumbprint) != 40 || !c.NotAfter.After(time.Now()) {
		t.Errorf("certificate: %+v", c)
	}
}

// An administrator who saves the configuration must not get the old copy: it would look
// like the trust was renewed.
func TestBuildSaml_IgnoresTheLocalCopy(t *testing.T) {
	setIdP(t, idpDown)
	cfg := startupConfig(t)
	if err := writeSamlMetadataCopy(samlMetadataCopy{URL: cfg.SAML.IdpMetadataURL, FetchedAt: time.Now(), Metadata: startupMetadata}); err != nil {
		t.Fatal(err)
	}
	if _, err := BuildSaml(cfg); !errors.Is(err, ErrSamlMetadataUnavailable) {
		t.Fatalf("err = %v, want ErrSamlMetadataUnavailable", err)
	}
}
