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
	config.Current.SAML.IdpMetadataMode = "online"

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
			if got := config.Current.SAML.IdpMetadataMode; got != "online" {
				t.Errorf("idp_metadata_mode = %q, want online: the client did not send it", got)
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

func TestSAMLConfigPut_UnknownMode(t *testing.T) {
	db := setupMigratedAPI(t)
	w := httptest.NewRecorder()
	SAMLConfigAPIHandler(db)(w, httptest.NewRequest(http.MethodPut, "/api/v1/saml/config", strings.NewReader(`{"enabled":false,"idp_metadata_mode":"other"}`)))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
}

// GET gives the state of the metadata of the IdP; a PUT of the same body does not write it.
func TestSAMLConfigGet_MetadataStatus(t *testing.T) {
	db := setupMigratedAPI(t)
	path := filepath.Join(t.TempDir(), "config.json")
	t.Setenv("DSC_CONFIG", path)
	if err := os.WriteFile(path, []byte(`{"saml":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	get := func() string {
		t.Helper()
		w := httptest.NewRecorder()
		SAMLConfigAPIHandler(db)(w, httptest.NewRequest(http.MethodGet, "/api/v1/saml/config", nil))
		return w.Body.String()
	}
	config.Current.SAML.Enabled = true
	const want = `"idp_metadata_status":{"enabled":true,"active":false,"mode":"hybrid","source":"","downloaded_at":null,"valid_until":null,"expires_at":null,"signing_certificates":[],"sp_certificate":{"active":false,"subject":"","thumbprint":"","not_before":null,"not_after":null,"days_remaining":0},"assertions_encrypted":null}`
	if body := get(); !strings.Contains(body, want) || !strings.Contains(body, `"enabled":true`) {
		t.Errorf("SAML enabled: %s", body)
	}
	config.Current.SAML.Enabled = false
	body := get()
	if !strings.Contains(body, `"idp_metadata_status":{"enabled":false,"active":false`) {
		t.Errorf("SAML disabled: %s", body)
	}
	w := httptest.NewRecorder()
	SAMLConfigAPIHandler(db)(w, httptest.NewRequest(http.MethodPut, "/api/v1/saml/config", strings.NewReader(body)))
	if w.Code != http.StatusNoContent {
		t.Fatalf("PUT: %d %s", w.Code, w.Body.String())
	}
	if saved, _ := os.ReadFile(path); strings.Contains(string(saved), "idp_metadata_status") {
		t.Errorf("config.json: %s", saved)
	}
}
