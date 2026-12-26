package cli

import (
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/engine"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/logx"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// TestServiceRotates: a refresh of the service replaces the certificate when the server
// asks for it, and the same engine goes on with the new one.
func TestServiceRotates(t *testing.T) {
	ta, windows := certApp(t)
	known, ask, refused := "", true, 0
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sum := sha1.Sum(r.TLS.PeerCertificates[0].Raw)
		if hex.EncodeToString(sum[:]) != known {
			refused++
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		if strings.HasSuffix(r.URL.Path, "CertificateRotation") {
			var body struct {
				RotationInformation struct{ CertificateInformation struct{ Thumbprint string } }
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			known, ask = body.RotationInformation.CertificateInformation.Thumbprint, false
			w.WriteHeader(http.StatusCreated)
			return
		}
		if ask {
			w.Header().Set("DSC-certificateRotation", "True")
		}
		_, _ = io.WriteString(w, `{"NodeStatus":"OK","Details":[]}`)
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	defer srv.Close()
	ca := writeFile(t, filepath.Join(filepath.Dir(ta.ConfigPath), "ca.pem"), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
	conf, _ := json.Marshal(map[string]any{"server_url": srv.URL, "server_ca_file": ca, "proxy": map[string]any{"bypass": []string{"127.0.0.1"}}})
	writeFile(t, ta.ConfigPath, string(conf))

	ta.mustRun(t, "cert", "install")
	if err := ta.stateStore().Update(func(s *state.State) error {
		s.Enrolled, s.AgentID = true, "11111111-1111-1111-1111-111111111111"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	known = currentThumb(t, ta)
	before := known
	sink := &recordingSink{}
	logger := logx.New(nil, logx.LevelInfo, sink)
	eng, err := ta.newEngine(logger)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		_ = ta.refresh(context.Background(), eng, logger) // DSC is not there
		if st := loadState(t, ta); st.LastRun.ErrorCode == "server_refused" {
			t.Fatalf("refresh %d: the server refused the node", i)
		}
	}
	if got := currentThumb(t, ta); got == before || got != known || refused != 0 {
		t.Fatalf("thumbprint %q -> %q, server knows %q, %d refused", before, got, known, refused)
	}
	rotated := 0
	for _, id := range sink.ids {
		if id == uint32(logx.EventCertRotated) {
			rotated++
		}
	}
	if rotated != 1 || len(windows.files) != 2 {
		t.Fatalf("events = %v, imports = %d", sink.ids, len(windows.files))
	}
}

// TestCredentialKey: the LCM changes its certificate only for a MOF that needs it.
func TestCredentialKey(t *testing.T) {
	ta, _ := certApp(t)
	mof := []byte(`Password = "-----BEGIN CMS-----\n` + cmsForSerial2a + `\n-----END CMS-----";`)
	ctx := context.Background()
	if err := ta.credentialKey(ctx, mof); err != nil || ta.lcm.neutral {
		t.Fatalf("a node without the certificate in Windows: err = %v", err)
	}
	ta.mustRun(t, "cert", "install")
	if err := ta.credentialKey(ctx, mof); err != engine.ErrOtherCertificate {
		t.Fatalf("err = %v, want ErrOtherCertificate", err)
	}
	if err := ta.credentialKey(ctx, []byte("// mof")); err != nil || ta.lcm.neutral {
		t.Fatalf("no credential: err = %v, LCM changed = %v", err, ta.lcm.neutral)
	}
	if err := ta.stateStore().Update(func(s *state.State) error {
		s.FormerCert = state.CertRef{Thumbprint: "FF", Serial: "2a"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := ta.credentialKey(ctx, mof); err != nil || ta.lcm.s.CertificateID != "FF" {
		t.Fatalf("former certificate: err = %v, LCM = %q", err, ta.lcm.s.CertificateID)
	}
	// An upgrade in between does not take it from the LCM.
	ta.mustRun(t, "lcm", "neutralise")
	if ta.lcm.s.CertificateID != "FF" {
		t.Fatalf("LCM = %q after an upgrade", ta.lcm.s.CertificateID)
	}
}

// cmsForSerial2a is a credential for a certificate whose serial number is 0x2a.
const cmsForSerial2a = "MIIBhQYJKoZIhvcNAQcDoIIBdjCCAXICAQAxggEtMIIBKQIBADARMAwxCjAIBgNVBAMMAXgCASowDQYJKoZIhvcNAQEBBQAEggEAkYWLCbghOuU3OOp7UMchnQlXG43oUAH87bae75GwBz2/Ur/SusMI1WzS2eDwooQfPBgDIUh82WH/pW1ymBMD0yf40WLxHuFnShAGtc0zPeF4xLd3YCXCUmHpOVgNf9AxeYznTatXTI7ESiTyysoYosgtGbFe73ZTnNIkGmmK1g+R/8gulVoCaH5wADEHmrF6cbewV7p7dX8hHjghYthO8VFQHF5eE8CxrYpg65P3cr0OjZ1mtbEvU9DfReJHYVtxpbey3Jmz6abDGnfeB3VyEkx1l3WtmUn8ireVR+55/6B4/0R7BvJWncThM17aihOaa6k4wwelejhpl2csuEyCyTA8BgkqhkiG9w0BBwEwHQYJYIZIAWUDBAEqBBBT2QUsT5gfdkVo6aEnnLlEgBArpBk2zE0yHLw8qBf/5YsV"
