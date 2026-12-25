package auth

import "testing"

// TestIsStableSAMLNameIDFormat_EmailAddressCaseInsensitive locks in the fix for
// the "SAML federated identity missing" regression: the crewjam/saml library and
// real IdPs emit the e-mail NameID format as "emailAddress" (capital A), but the
// stable-format set was keyed on the lower-cased "emailaddress". With a
// case-sensitive lookup that meant a valid, stable e-mail NameID was rejected as
// unstable and the SAML login failed closed. Lookup must be case-insensitive.
// SEC4/F15: e-mail (mutable) is accepted only when the operator allows it.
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
		if !IsStableSAMLNameIDFormat(v, true) {
			t.Errorf("expected %q to be accepted when mutable NameID is allowed", v)
		}
		if IsStableSAMLNameIDFormat(v, false) {
			t.Errorf("expected %q to be refused when mutable NameID is disallowed", v)
		}
	}
}

// TestIsStableSAMLNameIDFormat_StableAndUnstable covers the forms that must be
// accepted regardless of the mutable-NameID flag (persistent), the forms accepted
// only when the flag is on (email, unspecified, empty) and the forms that must
// always be rejected (transient, entity).
func TestIsStableSAMLNameIDFormat_StableAndUnstable(t *testing.T) {
	// persistent is immutable by contract: accepted whether or not the flag is on.
	for _, allow := range []bool{true, false} {
		v := "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
		if !IsStableSAMLNameIDFormat(v, allow) {
			t.Errorf("expected persistent to be stable regardless of allowMutable=%v", allow)
		}
	}

	// Mutable formats (empty, unspecified) are accepted only when the flag is on.
	mutable := []string{
		"",
		"urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
		"urn:oasis:names:tc:SAML:2.0:nameid-format:unspecified",
	}
	for _, v := range mutable {
		if !IsStableSAMLNameIDFormat(v, true) {
			t.Errorf("expected %q to be stable when mutable NameID is allowed", v)
		}
		if IsStableSAMLNameIDFormat(v, false) {
			t.Errorf("expected %q NOT to be stable when mutable NameID is disallowed", v)
		}
	}

	// transient / entity are never stable, regardless of the flag.
	unstable := []string{
		"urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
		"urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
	}
	for _, v := range unstable {
		for _, allow := range []bool{true, false} {
			if IsStableSAMLNameIDFormat(v, allow) {
				t.Errorf("expected %q NOT to be a stable NameID format (allow=%v)", v, allow)
			}
		}
	}
}

// TestIsMutableSAMLNameIDFormat verifies the SEC4/F15 helper that flags a
// binding as relying on a mutable NameID format (for the login warning/audit).
func TestIsMutableSAMLNameIDFormat(t *testing.T) {
	mutable := []string{
		"",
		"urn:oasis:names:tc:saml:1.1:nameid-format:emailaddress",
		"urn:oasis:names:tc:saml:2.0:nameid-format:emailaddress",
		"urn:oasis:names:tc:saml:2.0:nameid-format:unspecified",
	}
	for _, v := range mutable {
		if !IsMutableSAMLNameIDFormat(v) {
			t.Errorf("expected %q to be mutable", v)
		}
	}
	// persistent and the user_mapping.subject claim marker are not mutable.
	for _, v := range []string{
		"urn:oasis:names:tc:saml:2.0:nameid-format:persistent",
		"urn:openinfraops:saml:subject:claim",
	} {
		if IsMutableSAMLNameIDFormat(v) {
			t.Errorf("expected %q NOT to be mutable", v)
		}
	}
}
