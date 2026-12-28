package config

import "testing"

func TestSAMLMetadataMode(t *testing.T) {
	for _, tc := range []struct{ mode, file, want string }{
		{"", "", SAMLMetadataHybrid},
		{"", "idp.xml", SAMLMetadataOffline},
		{"online", "idp.xml", SAMLMetadataOnline},
		{"hybrid", "idp.xml", SAMLMetadataHybrid},
		{"offline", "", SAMLMetadataOffline},
		{"other", "", ""},
	} {
		got, err := SAMLConfig{IdpMetadataMode: tc.mode, IdpMetadataFile: tc.file}.MetadataMode()
		if got != tc.want || (err != nil) != (tc.want == "") {
			t.Errorf("mode %q, file %q: %q (%v), want %q", tc.mode, tc.file, got, err, tc.want)
		}
	}
}
