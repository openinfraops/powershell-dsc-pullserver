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

// samlMetadata is the metadata of the IdP and where it comes from.
type samlMetadata struct {
	entity *saml.EntityDescriptor
	// url and raw are set for a download only: it is worth a local copy.
	url string
	raw []byte
	// copiedAt is set when the local copy replaces a download that failed with fetchErr.
	copiedAt time.Time
	fetchErr error
	// expires is the end of the use of the local copy, zero when it has none.
	expires time.Time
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
// with useCopy, from the local copy when the IdP gives nothing usable.
func loadSamlMetadata(ctx context.Context, appCfg *config.AppConfig, useCopy bool) (samlMetadata, error) {
	if file := appCfg.SAML.IdpMetadataFile; file != "" {
		entity, err := readSamlMetadataFile(file)
		warnExpiredMetadata(entity)
		return samlMetadata{entity: entity}, err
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
			warnExpiredMetadata(entity)
			return samlMetadata{entity: entity, url: idpURL, raw: raw}, nil
		}
	}
	if useCopy {
		entity, at, copyErr := readSamlMetadataCopy(idpURL)
		if copyErr == nil {
			expires := copyExpiry(entity, at, appCfg.SAML.IdpMetadataMaxAgeDays)
			if expires.IsZero() || time.Now().Before(expires) {
				return samlMetadata{entity: entity, copiedAt: at, fetchErr: err, expires: expires}, nil
			}
			copyErr = fmt.Errorf("it expired on %s", expires.Format(time.RFC3339))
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

// copyExpiry returns when the local copy must no longer be used: at the end of the
// validity given by the IdP, or of saml.idp_metadata_max_age_days, whichever is first.
// It is zero when there is neither.
func copyExpiry(entity *saml.EntityDescriptor, fetchedAt time.Time, maxAgeDays int) time.Time {
	end := metadataValidUntil(entity)
	if maxAgeDays > 0 {
		if limit := fetchedAt.AddDate(0, 0, maxAgeDays); end.IsZero() || limit.Before(end) {
			end = limit
		}
	}
	return end
}

// warnExpiredMetadata reports metadata that is out of date although it comes from the IdP
// or from the administrator. It is used, as in 2.0.0: refusing it would stop the server.
func warnExpiredMetadata(entity *saml.EntityDescriptor) {
	if entity == nil {
		return
	}
	if end := metadataValidUntil(entity); !end.IsZero() && time.Now().After(end) {
		slog.Warn("[SAML] The metadata of the IdP is out of date", "valid_until", end.Format(time.RFC3339))
	}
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
func readSamlMetadataFile(path string) (*saml.EntityDescriptor, error) {
	if !filepath.IsAbs(path) {
		dir, err := samlConfigDir()
		if err != nil {
			return nil, err
		}
		path = filepath.Join(dir, path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("Error reading the IdP metadata file: %v", err)
	}
	defer f.Close()
	raw, err := readBounded(f)
	if err != nil {
		return nil, fmt.Errorf("Error reading the IdP metadata file: %v", err)
	}
	entity, err := samlsp.ParseMetadata(raw)
	if err != nil {
		slog.Error("[SAML] Invalid IdP metadata file", "path", path, "error", err)
		return nil, fmt.Errorf("Error: %s is not the metadata of a SAML identity provider", path)
	}
	return entity, nil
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
	if m.raw == nil {
		return
	}
	if err := writeSamlMetadataCopy(samlMetadataCopy{URL: m.url, FetchedAt: time.Now().UTC(), Metadata: string(m.raw)}); err != nil {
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
