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
	"sync"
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

func TestFollowSamlMetadata_InstallsOnceTheIdPAnswers(t *testing.T) {
	calls := 0
	setIdP(t, func() (int, string, error) {
		if calls++; calls < 3 {
			return idpDown()
		}
		return http.StatusOK, startupMetadata, nil
	})
	followSamlMetadata(t.Context(), startupConfig(t), samlInstalls(), samlMetadata{}, time.Millisecond)
	if calls != 3 || !SamlActive() || SamlIdPIssuer() != startupIdP {
		t.Fatalf("calls=%d active=%v issuer=%q", calls, SamlActive(), SamlIdPIssuer())
	}
}

// A change made by an administrator during a retry wins over that retry.
func TestFollowSamlMetadata_KeepsAChangeOfTheConfiguration(t *testing.T) {
	var chosen *samlsp.Middleware
	issuer := ""
	setIdP(t, func() (int, string, error) {
		InstallSamlMiddleware(chosen, issuer)
		return http.StatusOK, startupMetadata, nil
	})
	cfg := startupConfig(t)

	followSamlMetadata(t.Context(), cfg, samlInstalls(), samlMetadata{}, time.Millisecond)
	if SamlActive() {
		t.Fatal("SAML was disabled meanwhile: it must stay disabled")
	}

	if _, _, err := readSamlMetadataCopy(cfg.SAML.IdpMetadataURL); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("metadata that is not installed must not be kept: %v", err)
	}

	chosen, issuer = activeTestMiddleware(t), "https://other.example.test"
	followSamlMetadata(t.Context(), cfg, samlInstalls(), samlMetadata{}, time.Millisecond)
	if CurrentSamlMiddleware() != chosen || SamlIdPIssuer() != issuer {
		t.Fatalf("issuer = %q, want the one of the new configuration", SamlIdPIssuer())
	}
}

func TestFollowSamlMetadata_StopsWithTheServer(t *testing.T) {
	setIdP(t, idpDown)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() {
		followSamlMetadata(ctx, startupConfig(t), samlInstalls(), samlMetadata{}, time.Millisecond)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the retries go on after the shutdown")
	}
}

func idpUp() (int, string, error) { return http.StatusOK, startupMetadata, nil }

// The metadata of the last start is used when the IdP is down, whatever its age.
func TestInitSamlMiddleware_UsesTheLocalCopy(t *testing.T) {
	setIdP(t, idpUp)
	cfg := startupConfig(t)
	if err := InitSamlMiddleware(t.Context(), cfg); err != nil {
		t.Fatalf("first start: %v", err)
	}
	c := samlMetadataCopy{URL: cfg.SAML.IdpMetadataURL, FetchedAt: time.Now().AddDate(-2, 0, 0), Metadata: startupMetadata}
	if _, at, err := readSamlMetadataCopy(c.URL); err != nil || time.Since(at) > time.Minute {
		t.Fatalf("the first start must keep a copy: %v, %v", at, err)
	}
	if err := writeSamlMetadataCopy(c); err != nil {
		t.Fatal(err)
	}

	InstallSamlMiddleware(nil, "")
	samlMetadataTransport = idpFunc(idpDown)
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

// A retry ends with a real download, never with the copy it wants to replace.
func TestFollowSamlMetadata_IgnoresTheLocalCopy(t *testing.T) {
	calls := 0
	setIdP(t, func() (int, string, error) {
		if calls++; calls < 2 {
			return idpDown()
		}
		return idpUp()
	})
	cfg := startupConfig(t)
	old := time.Now().AddDate(0, 0, -1)
	if err := writeSamlMetadataCopy(samlMetadataCopy{URL: cfg.SAML.IdpMetadataURL, FetchedAt: old, Metadata: startupMetadata}); err != nil {
		t.Fatal(err)
	}
	followSamlMetadata(t.Context(), cfg, samlInstalls(), samlMetadata{}, time.Millisecond)
	if _, at, err := readSamlMetadataCopy(cfg.SAML.IdpMetadataURL); err != nil || calls != 2 || !at.After(old.Add(time.Hour)) {
		t.Fatalf("calls=%d copy=%v err=%v, want a new copy", calls, at, err)
	}
}

// With a metadata file, the server never contacts the IdP.
func TestInitSamlMiddleware_MetadataFile(t *testing.T) {
	setIdP(t, func() (int, string, error) {
		t.Error("the IdP must not be contacted")
		return idpDown()
	})
	dir, err := samlConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "idp.xml"), []byte(startupMetadata), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "secret.txt"), []byte("top-secret"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, file, url string
		ok              bool
	}{
		{"relative path, no url", "idp.xml", "", true},
		{"absolute path", filepath.Join(dir, "idp.xml"), "", true},
		{"the file wins over the url", "idp.xml", "https://idp.example.test/metadata.xml", true},
		{"missing file", "missing.xml", "", false},
		{"not metadata", "secret.txt", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			InstallSamlMiddleware(nil, "")
			cfg := startupConfig(t)
			cfg.SAML.IdpMetadataFile, cfg.SAML.IdpMetadataURL = tc.file, tc.url
			err := InitSamlMiddleware(t.Context(), cfg)
			if (err == nil) != tc.ok || SamlActive() != tc.ok {
				t.Fatalf("err=%v active=%v, want ok=%v", err, SamlActive(), tc.ok)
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

// waitFor waits until cond is true.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !cond(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timeout: %s", what)
		}
	}
}

// follow installs the build and follows its metadata with short intervals, until the end
// of the test.
func follow(t *testing.T, cfg *config.AppConfig, build *SamlBuild) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	installs := installSaml(build.Middleware, build.Issuer, build.metadata)
	go func() {
		defer close(done)
		followSamlMetadata(ctx, cfg, installs, build.metadata, 5*time.Millisecond)
	}()
	t.Cleanup(func() { cancel(); <-done })
}

// Metadata that expires while the server runs closes SAML, wherever it comes from, and
// new metadata opens it again.
func TestFollowSamlMetadata_Expiry(t *testing.T) {
	for _, source := range []string{SamlSourceURL, SamlSourceCopy, SamlSourceFile} {
		t.Run(source, func(t *testing.T) {
			var mu sync.Mutex
			end := time.Now().Add(1500 * time.Millisecond)
			answer, up := metadataValidTo(end.Add(time.Second).Truncate(time.Second)), source == SamlSourceURL
			setIdP(t, func() (int, string, error) {
				mu.Lock()
				defer mu.Unlock()
				if !up {
					return idpDown()
				}
				return http.StatusOK, answer, nil
			})
			cfg := startupConfig(t)
			dir, err := samlConfigDir()
			if err != nil {
				t.Fatal(err)
			}
			writeFile := func(content string) {
				tmp := filepath.Join(dir, "idp.new")
				if err := os.WriteFile(tmp, []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(tmp, filepath.Join(dir, "idp.xml")); err != nil {
					t.Fatal(err)
				}
			}
			switch source {
			case SamlSourceCopy:
				if err := writeSamlMetadataCopy(samlMetadataCopy{URL: cfg.SAML.IdpMetadataURL, FetchedAt: time.Now(), Metadata: answer}); err != nil {
					t.Fatal(err)
				}
			case SamlSourceFile:
				writeFile(answer)
				cfg.SAML.IdpMetadataFile = "idp.xml"
			}
			build, err := buildSaml(t.Context(), cfg, true)
			if err != nil {
				t.Fatal(err)
			}
			follow(t, cfg, build)
			status := CurrentSamlMetadataStatus()
			if !status.Active || status.Source != source || status.ValidUntil == nil || status.ExpiresAt == nil || !status.ValidUntil.Equal(*status.ExpiresAt) {
				t.Fatalf("status before the end: %+v", status)
			}

			waitFor(t, "SAML closes at the end date", func() bool { return !SamlActive() })
			if time.Now().Before(*status.ExpiresAt) {
				t.Error("SAML closed before the end date")
			}
			if after := CurrentSamlMetadataStatus(); after.Active || after.Source != source || after.ExpiresAt == nil {
				t.Errorf("status after the end: %+v", after)
			}

			renewed := metadataValidTo(time.Now().Add(48 * time.Hour))
			if source == SamlSourceFile {
				writeFile(renewed)
			}
			mu.Lock()
			answer, up = renewed, true
			mu.Unlock()
			waitFor(t, "SAML opens again", SamlActive)
		})
	}
}

// Metadata with an end date is renewed before it: SAML never closes.
func TestFollowSamlMetadata_RenewsBeforeTheEnd(t *testing.T) {
	var mu sync.Mutex
	answer := metadataValidTo(time.Now().Add(3 * time.Second))
	setIdP(t, func() (int, string, error) {
		mu.Lock()
		defer mu.Unlock()
		return http.StatusOK, answer, nil
	})
	cfg := startupConfig(t)
	build, err := buildSaml(t.Context(), cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	answer = metadataValidTo(time.Now().Add(time.Hour))
	mu.Unlock()
	first := *build
	follow(t, cfg, build)
	waitFor(t, "the new end date", func() bool {
		if !SamlActive() {
			t.Fatal("SAML closed although the IdP answers")
		}
		return CurrentSamlMetadataStatus().ExpiresAt.After(first.metadata.expires)
	})
}

// A change of the configuration ends the watch: the old end date closes nothing.
func TestFollowSamlMetadata_ExpiryKeepsAChangeOfTheConfiguration(t *testing.T) {
	setIdP(t, idpDown)
	past := samlMetadata{entity: &saml.EntityDescriptor{}, source: SamlSourceURL, expires: time.Now().Add(20 * time.Millisecond)}
	installs := installSaml(activeTestMiddleware(t), startupIdP, past)
	InstallSamlMiddleware(activeTestMiddleware(t), startupIdP)
	followSamlMetadata(t.Context(), startupConfig(t), installs, past, time.Millisecond)
	if !SamlActive() {
		t.Fatal("the configuration changed meanwhile: SAML must stay open")
	}
}

// Metadata that is already out of date never opens SAML, and the server starts. An
// administrator who saves such a configuration gets an error.
func TestInitSamlMiddleware_ExpiredMetadata(t *testing.T) {
	expired := metadataValidTo(time.Now().Add(-time.Hour))
	for _, source := range []string{SamlSourceURL, SamlSourceFile} {
		t.Run(source, func(t *testing.T) {
			setIdP(t, func() (int, string, error) { return http.StatusOK, expired, nil })
			cfg := startupConfig(t)
			if source == SamlSourceFile {
				path := filepath.Join(t.TempDir(), "idp.xml")
				if err := os.WriteFile(path, []byte(expired), 0600); err != nil {
					t.Fatal(err)
				}
				cfg.SAML.IdpMetadataFile = path
			}
			if err := InitSamlMiddleware(t.Context(), cfg); err != nil {
				t.Fatalf("the server must start: %v", err)
			}
			if s := CurrentSamlMetadataStatus(); s.Active || s.Source != source || s.ExpiresAt == nil {
				t.Errorf("status: %+v", s)
			}
			if _, err := BuildSaml(cfg); !errors.Is(err, ErrSamlMetadataUnavailable) || !strings.Contains(err.Error(), "expired") {
				t.Errorf("save: %v, want a refusal that names the end date", err)
			}
		})
	}
}

func TestSamlMetadata_NextLoad(t *testing.T) {
	in := func(d time.Duration) time.Time { return time.Now().Add(d) }
	for _, tc := range []struct {
		name     string
		m        samlMetadata
		min, max time.Duration
		needed   bool
	}{
		{"url without end", samlMetadata{source: SamlSourceURL}, 0, 0, false},
		{"file without end", samlMetadata{source: SamlSourceFile}, 0, 0, false},
		{"copy without end", samlMetadata{source: SamlSourceCopy}, time.Hour, time.Hour, true},
		{"far end", samlMetadata{source: SamlSourceURL, expires: in(8000 * 24 * time.Hour)}, 24 * time.Hour, 24 * time.Hour, true},
		{"near end", samlMetadata{source: SamlSourceURL, expires: in(10 * time.Hour)}, 4 * time.Hour, 5 * time.Hour, true},
		{"last minute", samlMetadata{source: SamlSourceCopy, expires: in(30 * time.Second)}, 20 * time.Second, 30 * time.Second, true},
		{"over", samlMetadata{source: SamlSourceFile, expires: in(-time.Hour)}, 0, 0, true},
	} {
		wait, needed := tc.m.nextLoad(time.Minute)
		if needed != tc.needed || wait < tc.min || wait > tc.max {
			t.Errorf("%s: %v, %v", tc.name, wait, needed)
		}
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
