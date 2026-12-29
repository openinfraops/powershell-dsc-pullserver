package config

import "fmt"

// The values of saml.idp_metadata_mode.
const (
	// SAMLMetadataHybrid starts with the local copy of the metadata, without waiting for
	// the IdP, and downloads it in the background.
	SAMLMetadataHybrid = "hybrid"
	// SAMLMetadataOnline only uses what the IdP answers: nothing is kept on the disk.
	SAMLMetadataOnline = "online"
	// SAMLMetadataOffline only reads saml.idp_metadata_file: the IdP is never contacted.
	SAMLMetadataOffline = "offline"
)

// MetadataMode returns the mode to use. Without a setting it is offline when a metadata
// file is given, and hybrid otherwise.
func (c SAMLConfig) MetadataMode() (string, error) {
	switch c.IdpMetadataMode {
	case SAMLMetadataHybrid, SAMLMetadataOnline, SAMLMetadataOffline:
		return c.IdpMetadataMode, nil
	case "":
		if c.IdpMetadataFile != "" {
			return SAMLMetadataOffline, nil
		}
		return SAMLMetadataHybrid, nil
	}
	return "", fmt.Errorf("saml.idp_metadata_mode %q is not valid: use hybrid, online or offline", c.IdpMetadataMode)
}

// ValidateMetadata reports a metadata setting that is not valid.
func (c SAMLConfig) ValidateMetadata() error {
	if c.IdpMetadataMaxAgeDays < 0 {
		return fmt.Errorf("saml.idp_metadata_max_age_days cannot be negative (%d): use 0 for no limit", c.IdpMetadataMaxAgeDays)
	}
	_, err := c.MetadataMode()
	return err
}
