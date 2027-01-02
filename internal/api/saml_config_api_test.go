package api

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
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

// writeIdPMetadata writes the metadata of an IdP, with a real certificate, and returns its path.
func writeIdPMetadata(t *testing.T, notAfter time.Time) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "idp"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "idp.xml")
	doc := `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.test"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>` +
		base64.StdEncoding.EncodeToString(der) + `</X509Certificate></X509Data></KeyInfo></KeyDescriptor><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/sso"/></IDPSSODescriptor></EntityDescriptor>`
	if err := os.WriteFile(path, []byte(doc), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// A PUT with SAML enabled opens the sign-in at once; a refused one changes nothing. An old
// URL, not valid any more, does not matter in the offline mode.
func TestSAMLConfigPut_Enabled(t *testing.T) {
	db := setupMigratedAPI(t)
	path := filepath.Join(t.TempDir(), "config.json")
	t.Setenv("DSC_CONFIG", path)
	if err := os.WriteFile(path, []byte(`{"saml":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { auth.InstallSamlMiddleware(nil, "") })
	put := func(file string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]interface{}{"enabled": true, "entity_id": "https://dsc.example.test", "idp_metadata_mode": "offline", "idp_metadata_file": file, "idp_metadata_url": "http://old.example.test/metadata"})
		w := httptest.NewRecorder()
		SAMLConfigAPIHandler(db)(w, httptest.NewRequest(http.MethodPut, "/api/v1/saml/config", strings.NewReader(string(body))))
		return w
	}
	good := writeIdPMetadata(t, time.Now().Add(10*24*time.Hour+time.Hour))
	if w := put(good); w.Code != http.StatusNoContent || !auth.SamlActive() {
		t.Fatalf("status %d, open=%v: %s", w.Code, auth.SamlActive(), w.Body.String())
	}
	var metrics strings.Builder
	writeSAMLMetrics(&metrics)
	for _, want := range []string{"\ndsc_saml_signin_open 1\n", "\ndsc_saml_idp_certificate_active 1\n", "\ndsc_saml_idp_certificate_days_remaining 10\n", "\ndsc_saml_sp_certificate_configured 0\n"} {
		if !strings.Contains(metrics.String(), want) {
			t.Errorf("metrics without %q:\n%s", want, metrics.String())
		}
	}

	before, _ := os.ReadFile(path)
	if w := put(good + ".missing"); w.Code != http.StatusInternalServerError {
		t.Errorf("missing file: status %d", w.Code)
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) || !auth.SamlActive() || config.Current.SAML.IdpMetadataFile != good {
		t.Errorf("a refused change was applied: open=%v file=%q", auth.SamlActive(), config.Current.SAML.IdpMetadataFile)
	}
}

func TestSAMLConfigPut_UnknownMode(t *testing.T) {
	db := setupMigratedAPI(t)
	for _, body := range []string{`{"enabled":false,"idp_metadata_mode":"other"}`, `{"enabled":false,"idp_metadata_max_age_days":-1}`, `{"enabled":false,"idp_metadata_url":"http://idp.example.test/m"}`} {
		w := httptest.NewRecorder()
		SAMLConfigAPIHandler(db)(w, httptest.NewRequest(http.MethodPut, "/api/v1/saml/config", strings.NewReader(body)))
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d: %s", body, w.Code, w.Body.String())
		}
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
	const want = `"idp_metadata_status":{"enabled":true,"active":false,"mode":"hybrid","source":"","downloaded_at":null,"valid_until":null,"expires_at":null,"signing_certificates":[],"sp_certificate":{"configured":false,"active":false,"subject":"","thumbprint":"","not_before":null,"not_after":null,"days_remaining":0}}`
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
