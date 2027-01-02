package auth

import (
	"context"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/crewjam/saml"
	samlsp "github.com/crewjam/saml/samlsp"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
)

// samlMetadataCopyName is the local copy of the last metadata downloaded, next to
// config.json. It decides who can sign in, exactly like config.json: whoever can write
// one can write the other.
const samlMetadataCopyName = "saml_idp_metadata.json"

// maxSamlMetadataSize bounds the metadata read from the IdP or from a file.
const maxSamlMetadataSize = 10 << 20

// Where the metadata in use comes from.
const (
	SamlSourceURL  = "url"  // downloaded from the IdP
	SamlSourceCopy = "copy" // the local copy of the last download
	SamlSourceFile = "file" // saml.idp_metadata_file
)

// samlRenewInterval is the longest time between two downloads of the metadata, and
// samlExpiryWarning the time before an end date when the log starts to warn.
const (
	samlRenewInterval = 24 * time.Hour
	samlExpiryWarning = 30 * 24 * time.Hour
)

// samlMetadata is the metadata of the IdP and where it comes from.
type samlMetadata struct {
	entity *saml.EntityDescriptor
	source string
	raw    []byte
	url    string
	// at is the date of the download, zero for a file.
	at time.Time
	// validUntil is the end of the validity given by the IdP. expires is when SAML sign-in
	// closes: the same date, sooner for a local copy, and never for a file. They are zero
	// when there is none.
	validUntil, expires time.Time
	// certs are the certificates that sign the answers of the IdP.
	certs []*x509.Certificate
	// spCert is the certificate of this server, in use with the metadata.
	spCert *x509.Certificate
}

// samlOutdatedError tells that there is metadata, but that its dates refuse it.
type samlOutdatedError struct {
	metadata samlMetadata
	reason   string
}

func (e *samlOutdatedError) Error() string {
	return fmt.Sprintf("%v: %s (source: %s)", ErrSamlMetadataUnavailable, e.reason, e.metadata.source)
}

func (e *samlOutdatedError) Unwrap() error { return ErrSamlMetadataUnavailable }

// otherIdP tells whether next comes from another IdP than the one that is known.
func (m samlMetadata) otherIdP(next samlMetadata) bool {
	return m.entity != nil && next.entity != nil && m.entity.EntityID != next.entity.EntityID
}

func (m samlMetadata) expired() bool { return !m.expires.IsZero() && !time.Now().Before(m.expires) }

// checked returns the metadata with its dates, or an error when nobody could sign in with
// it, or when it is out of date. The dates of a file are only reported: the server cannot
// get another one by itself.
func (m samlMetadata) checked(maxAgeDays int) (samlMetadata, error) {
	var err error
	if m.certs, err = usableMetadata(m.entity); err != nil {
		return samlMetadata{}, fmt.Errorf("%w: %v", ErrSamlMetadataUnavailable, err)
	}
	m.validUntil = metadataValidUntil(m.entity)
	if m.source == SamlSourceFile {
		return m, nil
	}
	m.expires = m.validUntil
	if m.source == SamlSourceCopy && maxAgeDays > 0 {
		if time.Until(m.at) > time.Hour {
			return samlMetadata{}, &samlOutdatedError{m, "its date is in the future (" + m.at.Format(time.RFC3339) + "), its age is not known"}
		}
		if limit := m.at.AddDate(0, 0, maxAgeDays); m.expires.IsZero() || limit.Before(m.expires) {
			m.expires = limit
		}
	}
	if m.expired() {
		return samlMetadata{}, &samlOutdatedError{m, "it expired on " + m.expires.Format(time.RFC3339)}
	}
	return m, nil
}

// usableMetadata returns the signing certificates of an IdP, or the reason why nobody could
// sign in with its metadata. The SAML library accepts it, and refuses every sign-in later.
func usableMetadata(entity *saml.EntityDescriptor) ([]*x509.Certificate, error) {
	if entity.EntityID == "" {
		return nil, errors.New("the metadata has no entityID")
	}
	signIn := false
	var certs []*x509.Certificate
	for _, idp := range entity.IDPSSODescriptors {
		for _, sso := range idp.SingleSignOnServices {
			signIn = signIn || sso.Location != "" && (sso.Binding == saml.HTTPRedirectBinding || sso.Binding == saml.HTTPPostBinding)
		}
		for _, key := range idp.KeyDescriptors {
			if key.Use != "" && key.Use != "signing" {
				continue
			}
			for _, c := range key.KeyInfo.X509Data.X509Certificates {
				der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(c.Data), ""))
				if err != nil {
					return nil, fmt.Errorf("a signing certificate of the metadata cannot be read: %v", err)
				}
				cert, err := x509.ParseCertificate(der)
				if err != nil {
					return nil, fmt.Errorf("a signing certificate of the metadata cannot be read: %v", err)
				}
				certs = append(certs, cert)
			}
		}
	}
	if !signIn {
		return nil, errors.New("the metadata has no sign-in address of an identity provider")
	}
	if len(certs) == 0 {
		return nil, errors.New("the metadata has no signing certificate")
	}
	return certs, nil
}

// nextCheck returns the time to wait before the metadata in use is loaded or checked
// again. The attempts get closer as its end date comes.
func (m samlMetadata) nextCheck(retry time.Duration, failed bool) time.Duration {
	wait := samlRenewInterval
	if m.source == SamlSourceCopy || failed {
		wait = 60 * retry // SAML works, so there is no hurry
	}
	if !m.expires.IsZero() {
		left := time.Until(m.expires)
		wait = min(wait, max(left/2, retry), max(left, 0))
	}
	return wait
}

// samlCopyMu makes the check of the installs and the write of the copy one step.
var samlCopyMu sync.Mutex

// keepCopy keeps what was downloaded for the next start, in the hybrid mode, unless
// something else was installed since the given count. The other modes delete the copy: the
// IdP can change while nobody renews it.
func (m samlMetadata) keepCopy(mode string, installs uint64) {
	if m.source == SamlSourceCopy {
		return
	}
	samlCopyMu.Lock()
	defer samlCopyMu.Unlock()
	if samlInstalls() != installs {
		return
	}
	if mode != config.SAMLMetadataHybrid {
		if err := removeSamlMetadataCopy(); err != nil {
			slog.Warn("[SAML] The local copy of the IdP metadata could not be deleted: delete it before you use the hybrid mode again", "file", samlMetadataCopyName, "error", err)
		}
		return
	}
	if err := writeSamlMetadataCopy(samlMetadataCopy{URL: m.url, FetchedAt: m.at, Metadata: string(m.raw)}); err != nil {
		slog.Warn("[SAML] The IdP metadata could not be kept for the next start", "error", err)
	}
}

// warnEndDates reports in time what the administrator has to renew: the certificate of
// the IdP, and the metadata file.
func (m samlMetadata) warnEndDates() {
	var last time.Time
	for _, c := range m.certs {
		if c.NotAfter.After(last) {
			last = c.NotAfter
		}
	}
	if !last.IsZero() && time.Until(last) < samlExpiryWarning {
		slog.Warn("[SAML] The last signing certificate of the IdP ends: the sign-ins are refused after that date without new metadata", "not_after", last.Format(time.RFC3339), "source", m.source)
	}
	if m.source == SamlSourceFile && !m.validUntil.IsZero() && time.Until(m.validUntil) < samlExpiryWarning {
		slog.Warn("[SAML] The IdP asks not to use the metadata file after its end date: replace it", "valid_until", m.validUntil.Format(time.RFC3339))
	}
}

// SamlMetadataStatus describes the metadata of the IdP in use. A date is nil when there
// is none.
type SamlMetadataStatus struct {
	// Enabled tells whether SAML is enabled in the configuration.
	Enabled bool `json:"enabled"`
	// Active tells whether SAML sign-in is open.
	Active bool `json:"active"`
	// Mode is the mode in use: "hybrid", "online" or "offline".
	Mode string `json:"mode"`
	// Source is "url", "copy" or "file", and empty when the server has no metadata.
	Source       string     `json:"source"`
	DownloadedAt *time.Time `json:"downloaded_at"`
	// ValidUntil is the end of the validity given by the IdP.
	ValidUntil *time.Time `json:"valid_until"`
	// ExpiresAt is when SAML sign-in closes without new metadata.
	ExpiresAt *time.Time `json:"expires_at"`
	// SigningCertificates are the certificates that the IdP signs with.
	SigningCertificates []SamlCertificate `json:"signing_certificates"`
	// SPCertificate is the certificate of this server, for the IdP to encrypt its answers.
	SPCertificate SamlSPCertificate `json:"sp_certificate"`
}

// SamlCertificate describes a certificate. A sign-in is refused when the certificate of
// the IdP that signed it is out of date.
type SamlCertificate struct {
	Subject string `json:"subject"`
	// Thumbprint is the SHA-1 of the certificate, the one that Entra ID and Windows show.
	Thumbprint string     `json:"thumbprint"`
	NotBefore  *time.Time `json:"not_before"`
	NotAfter   *time.Time `json:"not_after"`
	// DaysRemaining is the number of full days before NotAfter, negative after it.
	DaysRemaining int `json:"days_remaining"`
}

// SamlSPCertificate is the certificate of this server. Without one, Active is false and
// DaysRemaining is 0: a monitoring tool always gets a number.
type SamlSPCertificate struct {
	// Configured tells whether sp_key_file or sp_cert_file is set. When it is and Active is
	// not, SAML sign-in is closed: the files cannot be loaded.
	Configured bool `json:"configured"`
	Active     bool `json:"active"`
	SamlCertificate
}

// IdPDaysRemaining returns the days left of the signing certificate of the IdP that ends
// last, and false with 0 when there is none.
func (s SamlMetadataStatus) IdPDaysRemaining() (int, bool) {
	days := 0
	for i, c := range s.SigningCertificates {
		if i == 0 || c.DaysRemaining > days {
			days = c.DaysRemaining
		}
	}
	return days, len(s.SigningCertificates) > 0
}

// MetadataAgeHours returns the full hours since the download of the metadata in use, 0
// without a download.
func (s SamlMetadataStatus) MetadataAgeHours() int {
	if s.DownloadedAt == nil {
		return 0
	}
	return max(0, int(time.Since(*s.DownloadedAt).Hours()))
}

func describeCertificate(c *x509.Certificate, now time.Time) SamlCertificate {
	from, to := c.NotBefore.UTC(), c.NotAfter.UTC()
	return SamlCertificate{Subject: c.Subject.String(), Thumbprint: fmt.Sprintf("%X", sha1.Sum(c.Raw)),
		NotBefore: &from, NotAfter: &to,
		DaysRemaining: int(math.Floor(c.NotAfter.Sub(now).Hours() / 24))}
}

// CurrentSamlMetadataStatus returns the state of the live SAML runtime. cfg is the
// configuration in use.
func CurrentSamlMetadataStatus(cfg config.SAMLConfig) SamlMetadataStatus {
	samlRuntimeState.mu.RLock()
	defer samlRuntimeState.mu.RUnlock()
	date := func(t time.Time) *time.Time {
		if t.IsZero() {
			return nil
		}
		t = t.UTC()
		return &t
	}
	m := samlRuntimeState.metadata
	mode, _ := cfg.MetadataMode()
	now := time.Now()
	certs := []SamlCertificate{}
	for _, c := range m.certs {
		certs = append(certs, describeCertificate(c, now))
	}
	spCert := SamlSPCertificate{Configured: cfg.SPKeyFile != "" || cfg.SPCertFile != ""}
	if m.spCert != nil {
		spCert.Active, spCert.SamlCertificate = true, describeCertificate(m.spCert, now)
	}
	return SamlMetadataStatus{Enabled: cfg.Enabled, Active: liveSamlMiddleware() != nil, Mode: mode, Source: m.source,
		DownloadedAt: date(m.at), ValidUntil: date(m.validUntil), ExpiresAt: date(m.expires), SigningCertificates: certs, SPCertificate: spCert}
}

// samlMetadataCopy is the content of the local copy. The URL is recorded so that the
// copy of one IdP is never used for another one.
type samlMetadataCopy struct {
	URL       string    `json:"url"`
	FetchedAt time.Time `json:"fetched_at"`
	Metadata  string    `json:"metadata"`
}

// loadSamlMetadata returns the metadata of the IdP: from saml.idp_metadata_file in the
// offline mode, and the network is then never used; otherwise from saml.idp_metadata_url.
func loadSamlMetadata(ctx context.Context, appCfg *config.AppConfig, mode string) (samlMetadata, error) {
	if mode == config.SAMLMetadataOffline {
		entity, raw, err := readSamlMetadataFile(appCfg.SAML.IdpMetadataFile)
		if err != nil {
			return samlMetadata{}, err
		}
		return samlMetadata{entity: entity, source: SamlSourceFile, raw: raw}.checked(0)
	}
	idpURL := appCfg.SAML.IdpMetadataURL
	raw, err := fetchSamlMetadata(ctx, idpURL)
	if err != nil {
		return samlMetadata{}, fmt.Errorf("%w: %v", ErrSamlMetadataUnavailable, err)
	}
	entity, err := samlsp.ParseMetadata(raw)
	if err != nil {
		return samlMetadata{}, fmt.Errorf("%w: %v", ErrSamlMetadataUnavailable, err)
	}
	return samlMetadata{entity: entity, source: SamlSourceURL, url: idpURL, raw: raw, at: time.Now().UTC()}.checked(0)
}

// loadSamlCopy returns the local copy of the metadata, for the hybrid mode.
func loadSamlCopy(appCfg *config.AppConfig) (samlMetadata, error) {
	entity, at, err := readSamlMetadataCopy(appCfg.SAML.IdpMetadataURL)
	if err != nil {
		return samlMetadata{}, err
	}
	return samlMetadata{entity: entity, source: SamlSourceCopy, at: at}.checked(appCfg.SAML.IdpMetadataMaxAgeDays)
}

// metadataValidUntil returns the end of the validity given by the IdP in its metadata,
// zero when there is none.
func metadataValidUntil(entity *saml.EntityDescriptor) time.Time {
	var end time.Time
	keep := func(t *time.Time) {
		if t != nil && !t.IsZero() && (end.IsZero() || t.Before(end)) {
			end = *t
		}
	}
	keep(&entity.ValidUntil)
	for i := range entity.IDPSSODescriptors {
		keep(entity.IDPSSODescriptors[i].ValidUntil)
	}
	return end
}

// fetchSamlMetadata downloads the metadata document.
func fetchSamlMetadata(ctx context.Context, idpURL string) ([]byte, error) {
	parsed, err := url.Parse(idpURL)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, idpURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := newMetadataHTTPClient(parsed).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("the IdP answered with the status %d", resp.StatusCode)
	}
	return readBounded(resp.Body)
}

func readBounded(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxSamlMetadataSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxSamlMetadataSize {
		return nil, fmt.Errorf("the metadata is larger than %d bytes", maxSamlMetadataSize)
	}
	return b, nil
}

// readSamlMetadataFile reads the metadata file given by the administrator. A relative
// path starts next to config.json. The error does not quote the content: the API
// returns it, and the path can name any file.
func readSamlMetadataFile(path string) (*saml.EntityDescriptor, []byte, error) {
	if path == "" {
		return nil, nil, errors.New("Error: saml.idp_metadata_file is required in the offline mode")
	}
	if !filepath.IsAbs(path) {
		dir, err := samlConfigDir()
		if err != nil {
			return nil, nil, err
		}
		path = filepath.Join(dir, path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, fmt.Errorf("Error reading the IdP metadata file: %v", err)
	}
	defer f.Close()
	raw, err := readBounded(f)
	if err != nil {
		return nil, nil, fmt.Errorf("Error reading the IdP metadata file: %v", err)
	}
	entity, err := samlsp.ParseMetadata(raw)
	if err != nil {
		slog.Error("[SAML] Invalid IdP metadata file", "path", path, "error", err)
		return nil, nil, fmt.Errorf("Error: %s is not the metadata of a SAML identity provider", path)
	}
	return entity, raw, nil
}

func samlConfigDir() (string, error) {
	path, err := config.ConfigFilePath("config.json")
	if err != nil {
		return "", fmt.Errorf("locate the configuration directory: %w", err)
	}
	return filepath.Dir(path), nil
}

// readSamlMetadataCopy returns the local copy, if it was downloaded from idpURL.
func readSamlMetadataCopy(idpURL string) (*saml.EntityDescriptor, time.Time, error) {
	dir, err := samlConfigDir()
	if err != nil {
		return nil, time.Time{}, err
	}
	b, err := os.ReadFile(filepath.Join(dir, samlMetadataCopyName))
	if err != nil {
		return nil, time.Time{}, err
	}
	var c samlMetadataCopy
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, time.Time{}, err
	}
	if c.URL != idpURL || c.FetchedAt.IsZero() {
		return nil, time.Time{}, errors.New("it comes from another metadata URL")
	}
	entity, err := samlsp.ParseMetadata([]byte(c.Metadata))
	return entity, c.FetchedAt, err
}

func removeSamlMetadataCopy() error {
	dir, err := samlConfigDir()
	if err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(dir, samlMetadataCopyName)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// writeSamlMetadataCopy replaces the file in one step, so a crash never leaves half of it.
func writeSamlMetadataCopy(c samlMetadataCopy) error {
	dir, err := samlConfigDir()
	if err != nil {
		return err
	}
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, samlMetadataCopyName+".*.tmp") // 0600
	if err != nil {
		return err
	}
	_, err = tmp.Write(b)
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), filepath.Join(dir, samlMetadataCopyName))
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
	}
	return err
}
