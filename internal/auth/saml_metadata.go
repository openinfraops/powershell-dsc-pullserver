package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/crewjam/saml"
	samlsp "github.com/crewjam/saml/samlsp"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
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

// samlRenewInterval is the longest time between two loads of metadata that has an end
// date, and samlExpiryWarning the time before that date when the log starts to warn.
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
	// fetchErr is the reason why the local copy is used.
	fetchErr error
	// validUntil is the end of the validity given by the IdP. expires is when SAML sign-in
	// closes: the same date, or sooner for a local copy. They are zero when there is none.
	validUntil, expires time.Time
}

// samlExpiredError tells that there is metadata, but that it is out of date.
type samlExpiredError struct{ metadata samlMetadata }

func (e *samlExpiredError) Error() string {
	msg := fmt.Sprintf("%v: it expired on %s (source: %s)", ErrSamlMetadataUnavailable, e.metadata.expires.Format(time.RFC3339), e.metadata.source)
	if e.metadata.fetchErr != nil {
		msg += fmt.Sprintf(", and the IdP cannot be reached: %v", e.metadata.fetchErr)
	}
	return msg
}

func (e *samlExpiredError) Unwrap() error { return ErrSamlMetadataUnavailable }

func (m samlMetadata) expired() bool { return !m.expires.IsZero() && !time.Now().Before(m.expires) }

// checked returns the metadata with its dates, or an error when it is out of date.
func (m samlMetadata) checked(maxAgeDays int) (samlMetadata, error) {
	m.validUntil = metadataValidUntil(m.entity)
	m.expires = m.validUntil
	if m.source == SamlSourceCopy && maxAgeDays > 0 {
		if limit := m.at.AddDate(0, 0, maxAgeDays); m.expires.IsZero() || limit.Before(m.expires) {
			m.expires = limit
		}
	}
	if m.expired() {
		return samlMetadata{}, &samlExpiredError{m}
	}
	return m, nil
}

// nextLoad returns the time to wait before the metadata is loaded again, and false when
// it never has to be. The attempts get closer as the end date comes.
func (m samlMetadata) nextLoad(retry time.Duration) (time.Duration, bool) {
	wait := samlRenewInterval
	if m.source == SamlSourceCopy {
		wait = 60 * retry // SAML works, so there is no hurry
	} else if m.expires.IsZero() {
		return 0, false
	}
	if !m.expires.IsZero() {
		left := time.Until(m.expires)
		wait = min(wait, max(left/2, retry), max(left, 0))
	}
	return wait, true
}

// warnSoonExpired asks for a new file in time: nothing else can renew it.
func (m samlMetadata) warnSoonExpired() {
	if m.source == SamlSourceFile && !m.expires.IsZero() && time.Until(m.expires) < samlExpiryWarning {
		slog.Warn("[SAML] The IdP metadata file expires soon: replace it, or SAML sign-in will close", "expires_at", m.expires.Format(time.RFC3339))
	}
}

// SamlMetadataStatus describes the metadata of the IdP in use. A date is nil when there
// is none.
type SamlMetadataStatus struct {
	// Active tells whether SAML sign-in is open.
	Active bool `json:"active"`
	// Source is "url", "copy" or "file", and empty when the server has no metadata.
	Source       string     `json:"source"`
	DownloadedAt *time.Time `json:"downloaded_at"`
	// ValidUntil is the end of the validity given by the IdP.
	ValidUntil *time.Time `json:"valid_until"`
	// ExpiresAt is when SAML sign-in closes without new metadata.
	ExpiresAt *time.Time `json:"expires_at"`
}

// CurrentSamlMetadataStatus returns the state of the live SAML runtime.
func CurrentSamlMetadataStatus() SamlMetadataStatus {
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
	return SamlMetadataStatus{Active: samlRuntimeState.mw != nil, Source: m.source,
		DownloadedAt: date(m.at), ValidUntil: date(m.validUntil), ExpiresAt: date(m.expires)}
}

// samlMetadataCopy is the content of the local copy. The URL is recorded so that the
// copy of one IdP is never used for another one.
type samlMetadataCopy struct {
	URL       string    `json:"url"`
	FetchedAt time.Time `json:"fetched_at"`
	Metadata  string    `json:"metadata"`
}

// loadSamlMetadata returns the metadata of the IdP: from saml.idp_metadata_file when it
// is set, and the network is then never used; otherwise from saml.idp_metadata_url or,
// with useCopy, from the local copy when the IdP gives nothing usable. Metadata that is
// out of date is refused, wherever it comes from.
func loadSamlMetadata(ctx context.Context, appCfg *config.AppConfig, useCopy bool) (samlMetadata, error) {
	if file := appCfg.SAML.IdpMetadataFile; file != "" {
		entity, raw, err := readSamlMetadataFile(file)
		if err != nil {
			return samlMetadata{}, err
		}
		return samlMetadata{entity: entity, source: SamlSourceFile, raw: raw}.checked(0)
	}
	// Fail-closed: the IdP metadata is the source of the trusted signing
	// certificate, so it must be fetched over an authenticated (HTTPS) transport
	// from the configured IdP origin. A non-HTTPS or downgradeable URL would let
	// an on-path attacker substitute the IdP signing key and forge an admin
	// assertion.
	idpURL := appCfg.SAML.IdpMetadataURL
	if err := ValidateSAMLMetadataURL(idpURL); err != nil {
		return samlMetadata{}, fmt.Errorf("Error validating IdP Metadata URL: %v", err)
	}
	raw, err := fetchSamlMetadata(ctx, idpURL)
	if err == nil {
		var entity *saml.EntityDescriptor
		if entity, err = samlsp.ParseMetadata(raw); err == nil {
			return samlMetadata{entity: entity, source: SamlSourceURL, url: idpURL, raw: raw, at: time.Now().UTC()}.checked(0)
		}
	}
	if useCopy {
		entity, at, copyErr := readSamlMetadataCopy(idpURL)
		if copyErr == nil {
			return samlMetadata{entity: entity, source: SamlSourceCopy, at: at, fetchErr: err}.checked(appCfg.SAML.IdpMetadataMaxAgeDays)
		}
		if !errors.Is(copyErr, os.ErrNotExist) {
			slog.Warn("[SAML] The local copy of the IdP metadata cannot be used", "error", copyErr)
		}
	}
	return samlMetadata{}, fmt.Errorf("%w: %v", ErrSamlMetadataUnavailable, err)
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

// save keeps a local copy of metadata that was just downloaded. A failure is only
// logged: SAML works without the copy. The file is replaced in one step, so a crash
// never leaves half of it.
func (m samlMetadata) save() {
	if m.source != SamlSourceURL {
		return
	}
	if err := writeSamlMetadataCopy(samlMetadataCopy{URL: m.url, FetchedAt: m.at, Metadata: string(m.raw)}); err != nil {
		slog.Warn("[SAML] The IdP metadata could not be kept for the next start", "error", err)
	}
}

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
