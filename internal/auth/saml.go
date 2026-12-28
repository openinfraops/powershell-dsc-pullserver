package auth

import (
	"bytes"
	"context"
	"crypto"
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

// samlRetryInterval is the time between two attempts to download the metadata of an
// IdP that was unreachable at startup.
const samlRetryInterval = time.Minute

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
// An invalid configuration is an error. An IdP that gives no metadata is not: the
// nodes do not use SAML and must be served. The local copy of the last download is
// then used. Without a copy SAML sign-in stays closed. In both cases the download is
// tried again in the background until it succeeds, ctx ends, or an administrator
// changes the SAML configuration.
func InitSamlMiddleware(ctx context.Context, appCfg *config.AppConfig) error {
	build, err := buildSaml(ctx, appCfg, true)
	if errors.Is(err, ErrSamlMetadataUnavailable) {
		slog.Error("[SAML] The server starts without SAML sign-in and tries again in the background", "error", err, "interval", samlRetryInterval)
		var expired *samlExpiredError
		var metadata samlMetadata
		if errors.As(err, &expired) {
			metadata = expired.metadata
		}
		// A copy: the configuration can change while the retries run.
		cfg := *appCfg
		go followSamlMetadata(ctx, &cfg, installSaml(nil, "", metadata), metadata, samlRetryInterval)
		return nil
	}
	if err != nil {
		return err
	}
	build.Install(ctx)
	return nil
}

// SamlBuild is a SAML middleware that is ready to be installed.
type SamlBuild struct {
	Middleware *samlsp.Middleware // nil when SAML is disabled
	Issuer     string             // entity ID of the IdP
	cfg        config.AppConfig
	metadata   samlMetadata
}

// Install makes the build the live SAML runtime. Metadata that was just downloaded is
// kept for the next start. The metadata is then followed in the background until ctx ends.
func (b *SamlBuild) Install(ctx context.Context) {
	installs := installSaml(b.Middleware, b.Issuer, b.metadata)
	b.metadata.save()
	if b.Middleware == nil {
		return
	}
	if b.metadata.source == SamlSourceCopy {
		slog.Warn("[SAML] The IdP cannot be reached: using the local copy of its metadata", "error", b.metadata.fetchErr, "downloaded_at", b.metadata.at.Format(time.RFC3339))
	}
	b.metadata.warnSoonExpired()
	go followSamlMetadata(ctx, &b.cfg, installs, b.metadata, samlRetryInterval)
}

// followSamlMetadata renews the metadata in use, and closes SAML sign-in when it expires:
//   - without metadata, or once it expired, a new one is loaded at each retry interval;
//   - the local copy is replaced as soon as the IdP answers;
//   - metadata with an end date is loaded again before that date.
//
// It stops when there is nothing to follow, when ctx ends, or when something else was
// installed since the given count: an administrator changed the configuration.
func followSamlMetadata(ctx context.Context, appCfg *config.AppConfig, installs uint64, current samlMetadata, retry time.Duration) {
	open := current.entity != nil && !current.expired()
	for {
		wait := retry
		if open {
			var needed bool
			if wait, needed = current.nextLoad(retry); !needed {
				return
			}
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
		build, err := buildSaml(ctx, appCfg, false)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			slog.Warn("[SAML] The metadata of the IdP is still unavailable", "error", err)
			continue
		}
		if open && build.metadata.source == current.source && bytes.Equal(build.metadata.raw, current.raw) {
			current.warnSoonExpired()
			continue
		}
		if !installSamlIfUnchanged(build.Middleware, build.Issuer, build.metadata, installs) {
			return
		}
		installs++
		open = true
		current = build.metadata
		current.save()
		current.warnSoonExpired()
		slog.Info("[SAML] SAML sign-in uses the current metadata of the IdP", "issuer", build.Issuer, "source", current.source)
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
// the configuration is invalid, or when the IdP gives no metadata. The local copy is not
// used: an administrator who saves the configuration may do it to renew the trust. The
// runtime config endpoint uses it to validate/rebuild the middleware BEFORE persisting,
// so a failed rebuild fails closed without reporting success.
func BuildSaml(appCfg *config.AppConfig) (*SamlBuild, error) {
	return buildSaml(context.Background(), appCfg, false)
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

// buildSaml constructs a SAML middleware from the configuration. Everything that does
// not need the IdP is checked before the download, so that an invalid configuration is
// reported as such even when the IdP is down. With useCopy, the local copy of the
// metadata replaces a download that failed.
func buildSaml(ctx context.Context, appCfg *config.AppConfig, useCopy bool) (*SamlBuild, error) {
	if appCfg == nil || !appCfg.SAML.Enabled {
		return &SamlBuild{}, nil
	}
	// Dynamically resolve the key/cert file paths if necessary
	spKeyPath := appCfg.SAML.SPKeyFile
	spCertPath := appCfg.SAML.SPCertFile
	if !filepath.IsAbs(spKeyPath) || !filepath.IsAbs(spCertPath) {
		exePath, err := utils.ExePath()
		if err != nil {
			return nil, fmt.Errorf("Error locating executable: %v", err)
		}
		baseDir := filepath.Dir(exePath)
		if !filepath.IsAbs(spKeyPath) {
			spKeyPath = filepath.Join(baseDir, spKeyPath)
		}
		if !filepath.IsAbs(spCertPath) {
			spCertPath = filepath.Join(baseDir, spCertPath)
		}
	}
	// Load the private key and the certificate
	cert, err := tls.LoadX509KeyPair(spCertPath, spKeyPath)
	if err != nil {
		return nil, fmt.Errorf("Error loading SP key/cert: %v", err)
	}
	// Use the config's entity_id for the SP URL
	spURL := appCfg.SAML.EntityID
	parsedSpURL, err := url.Parse(spURL)
	if err != nil {
		return nil, fmt.Errorf("Error parsing SP URL: %v", err)
	}
	metadata, err := loadSamlMetadata(ctx, appCfg, useCopy)
	if err != nil {
		return nil, err
	}
	samlOptions := samlsp.Options{
		URL:            *parsedSpURL,
		Key:            cert.PrivateKey.(crypto.Signer),
		Certificate:    cert.Leaf,
		IDPMetadata:    metadata.entity,
		CookieName:     "saml_session",
		CookieSameSite: http.SameSiteNoneMode,
	}
	samlMiddleware, err := samlsp.New(samlOptions)
	if err != nil {
		return nil, fmt.Errorf("Error initializing SAML middleware: %v", err)
	}
	if samlMiddleware != nil {
		// Force the EntityID to the value from the config
		samlMiddleware.ServiceProvider.EntityID = appCfg.SAML.EntityID
	}
	return &SamlBuild{Middleware: samlMiddleware, Issuer: metadata.entity.EntityID, cfg: *appCfg, metadata: metadata}, nil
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
