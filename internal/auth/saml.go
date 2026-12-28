package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"time"

	samlsp "github.com/crewjam/saml/samlsp"
	"github.com/golang-jwt/jwt/v5"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/platform/utils"
)

// samlRuntimeState holds the live SAML middleware that the web routes dispatch
// through, and the entity ID of its IdP. It is atomically replaceable so that
// disabling SAML or rotating IdP trust takes effect immediately (revoking the live
// authentication path) without requiring a restart, and so a failed rebuild cannot
// leave a half-updated state.
var samlRuntimeState struct {
	mu     sync.RWMutex
	mw     *samlsp.Middleware
	issuer string
	// metadata is the one of mw, or the one that expired when SAML is closed.
	metadata samlMetadata
	// installs counts the calls to InstallSamlMiddleware: a background retry gives up
	// when an administrator changed the configuration since it started.
	installs uint64
}

// ErrSamlMetadataUnavailable is returned when the configuration is valid but the IdP
// gave no usable metadata: it is down, unreachable, or answers something else.
var ErrSamlMetadataUnavailable = errors.New("IdP metadata not available")

// errSamlSPKeyPair is returned when the key or the certificate of this server cannot be
// loaded: a file is missing, not readable or not valid.
var errSamlSPKeyPair = errors.New("Error loading SP key/cert")

// samlRetryInterval is the time between two attempts to download the metadata of an
// IdP that was unreachable at startup.
const samlRetryInterval = time.Minute

// samlBackground counts the running followSamlMetadata: the tests wait for their end.
var samlBackground sync.WaitGroup

// samlMetadataTransport replaces the default HTTP transport in the tests.
var samlMetadataTransport http.RoundTripper

// SetSamlMiddleware atomically installs the live SAML middleware. Passing nil
// removes the live SAML authentication path (used when SAML is disabled).
func SetSamlMiddleware(mw *samlsp.Middleware) {
	samlRuntimeState.mu.Lock()
	defer samlRuntimeState.mu.Unlock()
	samlRuntimeState.mw = mw
}

// CurrentSamlMiddleware returns the live SAML middleware, or nil when SAML is
// disabled / not initialized. It is the single source of truth the registered
// routes dispatch through, so a runtime configuration change is honoured without
// a restart.
func CurrentSamlMiddleware() *samlsp.Middleware {
	samlRuntimeState.mu.RLock()
	defer samlRuntimeState.mu.RUnlock()
	return samlRuntimeState.mw
}

// SamlActive reports whether SAML is currently enabled with a live middleware.
func SamlActive() bool { return CurrentSamlMiddleware() != nil }

// InitSamlMiddleware installs the SAML middleware of the configuration at startup.
//
// An invalid setting is an error. A missing file or missing metadata is not: the nodes do
// not use SAML and must be served. SAML sign-in is then closed until it is there.
//   - hybrid: the local copy is used at once, and the IdP is contacted in the background;
//   - online: the IdP is contacted once, then in the background if it does not answer;
//   - offline: the file is read, and nothing is contacted or checked.
func InitSamlMiddleware(ctx context.Context, appCfg *config.AppConfig) error {
	setup, err := prepareSaml(appCfg)
	if errors.Is(err, errSamlSPKeyPair) {
		slog.Error("[SAML] The server starts without SAML sign-in and tries again in the background", "error", err, "interval", samlRetryInterval)
		cfg, installs := *appCfg, installSaml(nil, "", samlMetadata{})
		samlBackground.Go(func() { waitForSPKeyPair(ctx, &cfg, installs, samlRetryInterval) })
		return nil
	}
	if err != nil {
		return err
	}
	if setup == nil {
		installSaml(nil, "", samlMetadata{})
		return nil
	}
	var metadata samlMetadata
	if setup.mode == config.SAMLMetadataHybrid {
		metadata, err = loadSamlCopy(&setup.cfg)
	} else {
		metadata, err = loadSamlMetadata(ctx, &setup.cfg, setup.mode)
	}
	if err != nil {
		if setup.mode == config.SAMLMetadataHybrid {
			slog.Info("[SAML] No local copy of the IdP metadata: SAML sign-in opens once it is downloaded", "reason", err)
		} else {
			slog.Error("[SAML] The server starts without SAML sign-in and tries again in the background", "error", err, "interval", samlRetryInterval)
		}
		var expired *samlExpiredError
		if errors.As(err, &expired) {
			metadata = expired.metadata
		}
		metadata.spCert = setup.cert.Leaf
		// The background only waits when the load that failed was a real attempt.
		installs := installSaml(nil, "", metadata)
		samlBackground.Go(func() {
			followSamlMetadata(ctx, setup, installs, metadata, samlRetryInterval, setup.mode == config.SAMLMetadataHybrid)
		})
		return nil
	}
	build, err := setup.build(metadata)
	if err != nil {
		return err
	}
	build.Install(ctx)
	return nil
}

// waitForSPKeyPair tries again until the key and the certificate of this server can be
// loaded, then loads the metadata. It stops like followSamlMetadata.
func waitForSPKeyPair(ctx context.Context, appCfg *config.AppConfig, installs uint64, retry time.Duration) {
	ticker := time.NewTicker(retry)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if samlInstalls() != installs {
			return
		}
		setup, err := prepareSaml(appCfg)
		if err != nil {
			slog.Warn("[SAML] SAML sign-in stays closed", "error", err)
			continue
		}
		none := samlMetadata{spCert: setup.cert.Leaf}
		if installSamlIfUnchanged(nil, "", none, installs) {
			followSamlMetadata(ctx, setup, installs+1, none, retry, true)
		}
		return
	}
}

// SamlBuild is a SAML middleware that is ready to be installed.
type SamlBuild struct {
	Middleware *samlsp.Middleware // nil when SAML is disabled
	Issuer     string             // entity ID of the IdP
	setup      *samlSetup
	metadata   samlMetadata
}

// Install makes the build the live SAML runtime, and follows its metadata in the
// background until ctx ends.
func (b *SamlBuild) Install(ctx context.Context) {
	installs := installSaml(b.Middleware, b.Issuer, b.metadata)
	if b.Middleware == nil {
		return
	}
	b.metadata.installed(b.setup.mode)
	samlBackground.Go(func() {
		followSamlMetadata(ctx, b.setup, installs, b.metadata, samlRetryInterval, b.metadata.source == SamlSourceCopy)
	})
}

// followSamlMetadata keeps the metadata up to date:
//   - without metadata, it is loaded at each retry interval until there is one;
//   - the local copy is replaced as soon as the IdP answers;
//   - downloaded metadata is downloaded again at least every day: this is how a new signing
//     certificate is known before the IdP uses it;
//   - a file is not read again: only its end dates are reported.
//
// SAML sign-in closes when the metadata expires. With now, the first load does not wait.
// It stops when ctx ends, or when something else was installed since the given count: an
// administrator changed the configuration.
func followSamlMetadata(ctx context.Context, setup *samlSetup, installs uint64, current samlMetadata, retry time.Duration, now bool) {
	open := current.entity != nil && !current.expired()
	failed := false
	for {
		wait := retry
		if open {
			wait = current.nextCheck(retry, failed)
		}
		if now {
			wait, now = 0, false
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if samlInstalls() != installs {
			return
		}
		if open && current.expired() {
			if !installSamlIfUnchanged(nil, "", current, installs) {
				return
			}
			installs++
			open = false
			slog.Error("[SAML] The metadata of the IdP expired: SAML sign-in is closed until there is a new one", "source", current.source, "expired_at", current.expires.Format(time.RFC3339))
		}
		if open && current.source == SamlSourceFile {
			current.warnEndDates()
			continue
		}
		metadata, err := loadSamlMetadata(ctx, &setup.cfg, setup.mode)
		var build *SamlBuild
		if err == nil {
			build, err = setup.build(metadata)
		}
		if ctx.Err() != nil {
			return
		}
		if failed = err != nil; failed {
			slog.Warn("[SAML] No new metadata of the IdP", "sign_in_open", open, "error", err)
			continue
		}
		if !installSamlIfUnchanged(build.Middleware, build.Issuer, build.metadata, installs) {
			return
		}
		if !open || current.source != metadata.source {
			slog.Info("[SAML] SAML sign-in uses the current metadata of the IdP", "issuer", build.Issuer, "source", metadata.source)
		}
		installs++
		open = true
		current = build.metadata
		current.installed(setup.mode)
	}
}

func samlInstalls() uint64 {
	samlRuntimeState.mu.RLock()
	defer samlRuntimeState.mu.RUnlock()
	return samlRuntimeState.installs
}

// installSamlIfUnchanged is InstallSamlMiddleware, unless another middleware was
// installed since the given count. It reports whether it installed this one.
func installSamlIfUnchanged(mw *samlsp.Middleware, issuer string, metadata samlMetadata, installs uint64) bool {
	samlRuntimeState.mu.Lock()
	defer samlRuntimeState.mu.Unlock()
	if samlRuntimeState.installs != installs {
		return false
	}
	samlRuntimeState.mw, samlRuntimeState.issuer, samlRuntimeState.metadata = mw, issuer, metadata
	samlRuntimeState.installs++
	return true
}

// BuildSaml builds (but does not install) the SAML middleware from the given
// configuration. The middleware is nil when SAML is disabled. It returns an error when
// the configuration is invalid, or when there is no metadata. The local copy is not used:
// an administrator who saves the configuration may do it to renew the trust. The runtime
// config endpoint uses it to validate/rebuild the middleware BEFORE persisting, so a
// failed rebuild fails closed without reporting success.
func BuildSaml(appCfg *config.AppConfig) (*SamlBuild, error) {
	setup, err := prepareSaml(appCfg)
	if err != nil {
		return nil, err
	}
	if setup == nil {
		return &SamlBuild{}, nil
	}
	metadata, err := loadSamlMetadata(context.Background(), &setup.cfg, setup.mode)
	if err != nil {
		return nil, err
	}
	return setup.build(metadata)
}

// InstallSamlMiddleware atomically installs a middleware (possibly nil) and its
// IdP issuer as the live SAML runtime.
func InstallSamlMiddleware(mw *samlsp.Middleware, issuer string) {
	installSaml(mw, issuer, samlMetadata{})
}

// installSaml is InstallSamlMiddleware. It returns the new count of installs.
func installSaml(mw *samlsp.Middleware, issuer string, metadata samlMetadata) uint64 {
	samlRuntimeState.mu.Lock()
	defer samlRuntimeState.mu.Unlock()
	samlRuntimeState.mw, samlRuntimeState.issuer, samlRuntimeState.metadata = mw, issuer, metadata
	samlRuntimeState.installs++
	return samlRuntimeState.installs
}

// samlSetup is the part of a SAML middleware that does not come from the IdP.
type samlSetup struct {
	cfg  config.AppConfig // a copy: the configuration can change while it is in use
	mode string
	url  url.URL
	cert tls.Certificate
}

// prepareSaml checks everything that does not need the IdP, so that an invalid
// configuration is reported as such even when the IdP is down. It returns nil when SAML
// is disabled.
func prepareSaml(appCfg *config.AppConfig) (*samlSetup, error) {
	if appCfg == nil || !appCfg.SAML.Enabled {
		return nil, nil
	}
	mode, err := appCfg.SAML.MetadataMode()
	if err != nil {
		return nil, err
	}
	cert, err := loadSPKeyPair(&appCfg.SAML)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errSamlSPKeyPair, err)
	}
	// Use the config's entity_id for the SP URL
	parsedSpURL, err := url.Parse(appCfg.SAML.EntityID)
	if err != nil {
		return nil, fmt.Errorf("Error parsing SP URL: %v", err)
	}
	// Fail-closed: the IdP metadata is the source of the trusted signing
	// certificate, so it must be fetched over an authenticated (HTTPS) transport
	// from the configured IdP origin. A non-HTTPS or downgradeable URL would let
	// an on-path attacker substitute the IdP signing key and forge an admin
	// assertion.
	if mode != config.SAMLMetadataOffline {
		if err := ValidateSAMLMetadataURL(appCfg.SAML.IdpMetadataURL); err != nil {
			return nil, fmt.Errorf("Error validating IdP Metadata URL: %v", err)
		}
	}
	return &samlSetup{cfg: *appCfg, mode: mode, url: *parsedSpURL, cert: cert}, nil
}

// samlProcessKey signs the cookies of the SAML sign-in when the server has no SP key. It
// changes at each start: only the sign-ins in progress are lost.
var samlProcessKey = sync.OnceValues(func() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 2048) })

// loadSPKeyPair loads the key and the certificate of this server. They are optional: with
// neither setting, the IdP cannot encrypt its answers, and the certificate is nil.
func loadSPKeyPair(cfg *config.SAMLConfig) (tls.Certificate, error) {
	spKeyPath, spCertPath := cfg.SPKeyFile, cfg.SPCertFile
	if spKeyPath == "" && spCertPath == "" {
		key, err := samlProcessKey()
		return tls.Certificate{PrivateKey: key}, err
	}
	if spKeyPath == "" || spCertPath == "" {
		return tls.Certificate{}, errors.New("sp_key_file and sp_cert_file go together: set both, or none")
	}
	// Relative paths start next to the executable.
	exePath, err := utils.ExePath()
	if err != nil {
		return tls.Certificate{}, err
	}
	if !filepath.IsAbs(spKeyPath) {
		spKeyPath = filepath.Join(filepath.Dir(exePath), spKeyPath)
	}
	if !filepath.IsAbs(spCertPath) {
		spCertPath = filepath.Join(filepath.Dir(exePath), spCertPath)
	}
	return tls.LoadX509KeyPair(spCertPath, spKeyPath)
}

// build constructs the middleware that trusts the given metadata.
func (s *samlSetup) build(metadata samlMetadata) (*SamlBuild, error) {
	samlMiddleware, err := samlsp.New(samlsp.Options{
		URL:            s.url,
		Key:            s.cert.PrivateKey.(crypto.Signer),
		Certificate:    s.cert.Leaf,
		IDPMetadata:    metadata.entity,
		CookieName:     "saml_session",
		CookieSameSite: http.SameSiteNoneMode,
	})
	if err != nil {
		return nil, fmt.Errorf("Error initializing SAML middleware: %v", err)
	}
	if samlMiddleware != nil {
		// Force the EntityID to the value from the config
		samlMiddleware.ServiceProvider.EntityID = s.cfg.SAML.EntityID
	}
	metadata.spCert = s.cert.Leaf
	return &SamlBuild{Middleware: samlMiddleware, Issuer: metadata.entity.EntityID, setup: s, metadata: metadata}, nil
}

// ValidateSAMLMetadataURL returns an error unless idpURL is an absolute HTTPS URL
// with a non-empty host. The IdP metadata is the source of the signing
// certificate trusted by the SAML middleware, so fetching it over a non-HTTPS
// (or HTTPS→HTTP downgradeable) transport lets an on-path attacker substitute
// the IdP signing key and forge an assertion for the configured admin group.
// An insecure URL is therefore rejected (fail-closed). It is applied to every
// configuration source (config.json and the PUT /api/v1/saml/config endpoint).
func ValidateSAMLMetadataURL(idpURL string) error {
	parsed, err := url.Parse(idpURL)
	if err != nil {
		return fmt.Errorf("invalid IdP metadata URL: %w", err)
	}
	if !strings.EqualFold(parsed.Scheme, "https") {
		return fmt.Errorf("IdP metadata URL must use HTTPS (got scheme %q)", parsed.Scheme)
	}
	if parsed.Hostname() == "" {
		return fmt.Errorf("IdP metadata URL must be an absolute URL with a non-empty host")
	}
	return nil
}

// SetSamlIdPIssuer records the IdP entity ID (issuer). It is called by the tests.
func SetSamlIdPIssuer(issuer string) {
	samlRuntimeState.mu.Lock()
	defer samlRuntimeState.mu.Unlock()
	samlRuntimeState.issuer = issuer
}

// SamlIdPIssuer returns the validated IdP entity ID, or "" if SAML is not
// configured / not yet initialized. SAMLLoginHandler combines it with the assertion
// Subject/NameID to resolve the immutable federated identity of a SAML principal.
func SamlIdPIssuer() string {
	samlRuntimeState.mu.RLock()
	defer samlRuntimeState.mu.RUnlock()
	return samlRuntimeState.issuer
}

// SamlIssuedSessionRevoked reports whether a JWT session that was issued through
// SAML is no longer valid because SAML was disabled at runtime or its IdP trust
// was rotated. A token is revocation-checked only when it carries the "saml"
// source marker (set by SAMLLoginHandler); local/password sessions are unaffected.
//
// When SAML is disabled the live middleware is removed (SamlActive()==false) and
// every SAML-derived session is revoked. When SAML stays enabled but the IdP
// trust is rotated, only sessions whose recorded IdP issuer differs from the
// current one are revoked. This makes disabling SAML or rotating trust revoke
// already-issued SAML application sessions immediately, not just future ones.
func SamlIssuedSessionRevoked(claims jwt.MapClaims) bool {
	if claims == nil {
		return false
	}
	src, _ := claims["src"].(string)
	if src != "saml" {
		return false
	}
	if !SamlActive() {
		return true
	}
	tokIssuer, _ := claims["saml_issuer"].(string)
	return tokIssuer == "" || tokIssuer != SamlIdPIssuer()
}

// StableSAMLNameIDFormats are the SAML NameID formats whose value the IdP can
// reassign (an e-mail address, a display name) and that are therefore only
// accepted to bind a federated identity when the operator explicitly allows it
// (dsc_settings.saml_allow_mutable_nameid = 1). Keys are stored lower-cased and
// the lookup normalises the incoming format to lower case. 'persistent' is
// immutable by contract and handled separately; 'transient' and 'entity'
// (re-issued per login) never match.
var StableSAMLNameIDFormats = map[string]bool{
	"urn:oasis:names:tc:saml:1.1:nameid-format:emailaddress": true,
	"urn:oasis:names:tc:saml:1.1:nameid-format:unspecified":  true,
	"urn:oasis:names:tc:saml:2.0:nameid-format:emailaddress": true,
	"urn:oasis:names:tc:saml:2.0:nameid-format:unspecified":  true,
}

// IsStableSAMLNameIDFormat reports whether a SAML NameID format yields a value
// that is stable across logins, so it may be used as the immutable federated
// identity. Only `persistent` is immutable by contract. emailAddress, unspecified
// and an empty format identify a principal by a value the IdP can reassign (an
// e-mail address, a display name), so they are accepted only when allowMutable is
// true (dsc_settings.saml_allow_mutable_nameid, SEC4/F15). A transient or entity
// NameID is re-issued on (or per) login and must never be used as an identity —
// an IdP that issues a transient Subject would otherwise re-bind a different
// value on every login, breaking login on the second assertion.
func IsStableSAMLNameIDFormat(format string, allowMutable bool) bool {
	f := strings.ToLower(strings.TrimSpace(format))
	if f == "" {
		// An omitted/empty format is not persistent by contract; accept it only
		// when the operator explicitly allowed mutable NameIDs (fresh default 0).
		return allowMutable
	}
	if f == "urn:oasis:names:tc:saml:2.0:nameid-format:persistent" {
		return true
	}
	// emailAddress / unspecified (1.1 and 2.0): mutable, accepted only when the
	// escape hatch is on. 'transient'/'entity' lower-case URLs never match the map.
	if StableSAMLNameIDFormats[f] {
		return allowMutable
	}
	return false
}

// IsMutableSAMLNameIDFormat reports whether a NameID format is one whose value
// the IdP can reassign (emailAddress, unspecified or empty). These are the
// formats accepted for a federated identity only when the operator has set
// dsc_settings.saml_allow_mutable_nameid. persistent and the configured
// user_mapping.subject claim marker are immutable and never reported mutable;
// transient/entity are re-issued per login and never acceptable.
func IsMutableSAMLNameIDFormat(format string) bool {
	f := strings.ToLower(strings.TrimSpace(format))
	if f == "" {
		return true
	}
	if f == "urn:oasis:names:tc:saml:2.0:nameid-format:persistent" {
		return false
	}
	return StableSAMLNameIDFormats[f]
}

// newMetadataHTTPClient returns the dedicated HTTP client used to fetch the SAML
// IdP metadata. It enforces HTTPS at every hop via a redirect policy that
// rejects any redirect that downgrades to plain HTTP, and that restricts
// redirects to the configured IdP origin so a response/redirect cannot point the
// trust decision at an attacker-controlled host.
func newMetadataHTTPClient(idpOrigin *url.URL) *http.Client {
	return &http.Client{
		Timeout:   15 * time.Second,
		Transport: samlMetadataTransport, // nil: the default one
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !strings.EqualFold(req.URL.Scheme, "https") {
				return fmt.Errorf("refusing to follow a redirect to a non-HTTPS URL %q: SAML IdP metadata must be fetched over HTTPS", req.URL.String())
			}
			if len(via) > 0 && idpOrigin != nil && !strings.EqualFold(req.URL.Hostname(), idpOrigin.Hostname()) {
				return fmt.Errorf("refusing to follow a redirect to host %q (expected %q): SAML IdP metadata must be fetched from the configured IdP origin", req.URL.Hostname(), idpOrigin.Hostname())
			}
			return nil
		},
	}
}
