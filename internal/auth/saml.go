package auth

import (
	"context"
	"crypto"
	"crypto/tls"
	"fmt"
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
// through. It is atomically replaceable so that disabling SAML or rotating IdP
// trust takes effect immediately (revoking the live authentication path) without
// requiring a restart, and so a failed rebuild cannot leave a half-updated state.
var samlRuntimeState struct {
	mu sync.RWMutex
	mw *samlsp.Middleware
}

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

// InitSamlMiddleware initializes the SAML middleware from the configuration and
// installs it as the live runtime middleware. Returns the middleware (or nil
// when SAML is disabled). On a build failure it fails closed and leaves the
// previous runtime state in place.
func InitSamlMiddleware(appCfg *config.AppConfig) (*samlsp.Middleware, error) {
	mw, issuer, err := buildSamlMiddleware(appCfg)
	if err != nil {
		return nil, err
	}
	SetSamlMiddleware(mw)
	SetSamlIdPIssuer(issuer)
	return mw, nil
}

// BuildSamlMiddleware builds (but does not install) the SAML middleware from the
// given configuration. It returns nil (and an empty issuer) when SAML is
// disabled, and an error when the configuration is invalid or the IdP metadata
// cannot be fetched. The runtime config endpoint uses it to validate/rebuild the
// middleware BEFORE persisting, so a failed rebuild fails closed without
// reporting success.
func BuildSamlMiddleware(appCfg *config.AppConfig) (*samlsp.Middleware, string, error) {
	return buildSamlMiddleware(appCfg)
}

// InstallSamlMiddleware atomically installs a middleware (possibly nil) and its
// IdP issuer as the live SAML runtime. It is called by the runtime config
// endpoint only after BuildSamlMiddleware succeeded.
func InstallSamlMiddleware(mw *samlsp.Middleware, issuer string) {
	SetSamlMiddleware(mw)
	SetSamlIdPIssuer(issuer)
}

// buildSamlMiddleware constructs a SAML middleware from the configuration. It
// returns (nil, "", nil) when SAML is disabled.
func buildSamlMiddleware(appCfg *config.AppConfig) (*samlsp.Middleware, string, error) {
	if appCfg == nil || !appCfg.SAML.Enabled {
		return nil, "", nil
	}
	// Dynamically resolve the key/cert file paths if necessary
	spKeyPath := appCfg.SAML.SPKeyFile
	spCertPath := appCfg.SAML.SPCertFile
	if !filepath.IsAbs(spKeyPath) || !filepath.IsAbs(spCertPath) {
		exePath, err := utils.ExePath()
		if err != nil {
			return nil, "", fmt.Errorf("Error locating executable: %v", err)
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
		return nil, "", fmt.Errorf("Error loading SP key/cert: %v", err)
	}
	// Use the config's entity_id for the SP URL
	spURL := appCfg.SAML.EntityID
	idpMetadataURL := appCfg.SAML.IdpMetadataURL
	// Fail-closed: the IdP metadata is the source of the trusted signing
	// certificate, so it must be fetched over an authenticated (HTTPS) transport
	// from the configured IdP origin. A non-HTTPS or downgradeable URL would let
	// an on-path attacker substitute the IdP signing key and forge an admin
	// assertion.
	if err := ValidateSAMLMetadataURL(idpMetadataURL); err != nil {
		return nil, "", fmt.Errorf("Error validating IdP Metadata URL: %v", err)
	}
	parsedIdpURL, err := url.Parse(idpMetadataURL)
	if err != nil {
		return nil, "", fmt.Errorf("Error parsing IdP Metadata URL: %v", err)
	}
	idpMetadata, err := samlsp.FetchMetadata(context.Background(), newMetadataHTTPClient(parsedIdpURL), *parsedIdpURL)
	if err != nil {
		return nil, "", fmt.Errorf("Error fetching IdP metadata: %v", err)
	}
	parsedSpURL, err := url.Parse(spURL)
	if err != nil {
		return nil, "", fmt.Errorf("Error parsing SP URL: %v", err)
	}
	samlOptions := samlsp.Options{
		URL:            *parsedSpURL,
		Key:            cert.PrivateKey.(crypto.Signer),
		Certificate:    cert.Leaf,
		IDPMetadata:    idpMetadata,
		CookieName:     "saml_session",
		CookieSameSite: http.SameSiteNoneMode,
	}
	samlMiddleware, err := samlsp.New(samlOptions)
	if err != nil {
		return nil, "", fmt.Errorf("Error initializing SAML middleware: %v", err)
	}
	if samlMiddleware != nil {
		// Force the EntityID to the value from the config
		samlMiddleware.ServiceProvider.EntityID = appCfg.SAML.EntityID
	}
	return samlMiddleware, idpMetadata.EntityID, nil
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

// samlIdPIssuer is the validated IdP entity ID recorded by InitSamlMiddleware.
// SAMLLoginHandler combines it with the assertion Subject/NameID to resolve the
// immutable federated identity of a SAML principal.
var samlIdPIssuer string

// SetSamlIdPIssuer records the IdP entity ID (issuer). It is called by
// InitSamlMiddleware at startup and by tests.
func SetSamlIdPIssuer(issuer string) { samlIdPIssuer = issuer }

// SamlIdPIssuer returns the recorded IdP entity ID, or "" if SAML is not
// configured / not yet initialized.
func SamlIdPIssuer() string { return samlIdPIssuer }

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
		Timeout: 15 * time.Second,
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
