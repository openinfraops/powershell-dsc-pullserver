package api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
)

// A client written before idp_metadata_file existed must not erase it.
func TestSAMLConfigPut_MetadataFile(t *testing.T) {
	db := setupMigratedAPI(t)
	path := filepath.Join(t.TempDir(), "config.json")
	t.Setenv("DSC_CONFIG", path)
	if err := os.WriteFile(path, []byte(`{"saml":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	config.Current.SAML.IdpMetadataFile = "idp.xml"
	config.Current.SAML.IdpMetadataMaxAgeDays = 7

	for _, tc := range []struct{ name, body, want string }{
		{"absent: kept", `{"enabled":false}`, "idp.xml"},
		{"new value", `{"enabled":false,"idp_metadata_file":"other.xml"}`, "other.xml"},
		{"empty: removed", `{"enabled":false,"idp_metadata_file":""}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			SAMLConfigAPIHandler(db)(w, httptest.NewRequest(http.MethodPut, "/api/v1/saml/config", strings.NewReader(tc.body)))
			if w.Code != http.StatusNoContent {
				t.Fatalf("status %d: %s", w.Code, w.Body.String())
			}
			if got := config.Current.SAML.IdpMetadataFile; got != tc.want {
				t.Errorf("idp_metadata_file = %q, want %q", got, tc.want)
			}
			if got := config.Current.SAML.IdpMetadataMaxAgeDays; got != 7 {
				t.Errorf("idp_metadata_max_age_days = %d, want 7: the client did not send it", got)
			}
			saved, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if has := strings.Contains(string(saved), "idp_metadata_file"); has != (tc.want != "") {
				t.Errorf("config.json: %s", saved)
			}
		})
	}
}
