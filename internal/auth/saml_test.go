package auth

import "testing"

// TestIsStableSAMLNameIDFormat_EmailAddressCaseInsensitive locks in the fix for
// the "SAML federated identity missing" regression: the crewjam/saml library and
// real IdPs emit the e-mail NameID format as "emailAddress" (capital A), but the
// stable-format set was keyed on the lower-cased "emailaddress". With a
// case-sensitive lookup that meant a valid, stable e-mail NameID was rejected as
// unstable and the SAML login failed closed. Lookup must be case-insensitive.
func TestIsStableSAMLNameIDFormat_EmailAddressCaseInsensitive(t *testing.T) {
	variants := []string{
		"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
		"urn:oasis:names:tc:SAML:1.1:nameid-format:emailaddress",
		"urn:oasis:names:tc:SAML:2.0:nameid-format:emailAddress",
		"urn:oasis:names:tc:SAML:2.0:nameid-format:emailaddress",
		// Leading/trailing whitespace (e.g. from XML) must be tolerated too.
		"  urn:oasis:names:tc:SAML:2.0:nameid-format:emailAddress  ",
	}
	for _, v := range variants {
		if !IsStableSAMLNameIDFormat(v) {
			t.Errorf("expected %q to be a stable NameID format", v)
		}
	}
}

// TestIsStableSAMLNameIDFormat_StableAndUnstable covers the forms that must be
// accepted (persistent, unspecified, empty) and the forms that must always be
// rejected (transient, entity) regardless of casing.
func TestIsStableSAMLNameIDFormat_StableAndUnstable(t *testing.T) {
	stable := []string{
		"",
		"urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
		"urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
		"urn:oasis:names:tc:SAML:2.0:nameid-format:unspecified",
	}
	for _, v := range stable {
		if !IsStableSAMLNameIDFormat(v) {
			t.Errorf("expected %q to be a stable NameID format", v)
		}
	}

	unstable := []string{
		"urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
		"urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
	}
	for _, v := range unstable {
		if IsStableSAMLNameIDFormat(v) {
			t.Errorf("expected %q NOT to be a stable NameID format", v)
		}
	}
}
