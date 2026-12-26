package cli

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// fakeWindowsCert records the calls of agent-certificate.ps1 and what it was given.
type fakeWindowsCert struct {
	calls []string
	files []map[string]string
	err   error
}

func (f *fakeWindowsCert) run(_ context.Context, args ...string) error {
	f.calls = append(f.calls, args[0])
	if args[0] == "-ImportFile" {
		data, err := os.ReadFile(args[1])
		if err != nil {
			return err
		}
		m := map[string]string{}
		if err := json.Unmarshal(data, &m); err != nil {
			return err
		}
		f.files = append(f.files, m)
	}
	return f.err
}

func certApp(t *testing.T) (*testApp, *fakeWindowsCert) {
	ta := newTestApp(t, t.TempDir())
	f := &fakeWindowsCert{}
	ta.WindowsCert = f.run
	return ta, f
}

func (ta *testApp) mustRun(t *testing.T, args ...string) {
	t.Helper()
	if code := ta.Run(args); code != 0 {
		t.Fatalf("%v: code = %d, stderr = %s", args, code, ta.stderr)
	}
}

// oldCertificate gives the node a certificate of an older agent: a real pair without
// the Document Encryption usage.
func oldCertificate(t *testing.T, ta *testApp) string {
	t.Helper()
	dir := filepath.Join(filepath.Dir(ta.ConfigPath), "certs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeOldPair(t, dir)
	return currentThumb(t, ta)
}

func currentThumb(t *testing.T, ta *testApp) string {
	t.Helper()
	id, err := ta.certStore().Current()
	if err != nil {
		t.Fatal(err)
	}
	return id.Cert.Thumbprint
}

func setEnrolled(t *testing.T, ta *testApp) {
	t.Helper()
	if err := ta.stateStore().Update(func(s *state.State) error { s.Enrolled, s.AgentID = true, "id"; return nil }); err != nil {
		t.Fatal(err)
	}
}

// TestCertInstallThenNeutralise: the certificate goes to Windows, the LCM uses it, its
// own one comes back with a restore, and no key file is left.
func TestCertInstallThenNeutralise(t *testing.T) {
	ta, f := certApp(t)
	ta.lcm.s = pullLCM()
	ta.lcm.s.CertificateID = "AA"
	ta.mustRun(t, "cert", "install")
	thumb := currentThumb(t, ta)
	if loadState(t, ta).WindowsCert != thumb || len(f.files) != 1 || f.files[0]["D"] == "" {
		t.Fatalf("state = %q, want %q; files = %d", loadState(t, ta).WindowsCert, thumb, len(f.files))
	}
	if left, _ := os.ReadDir(ta.protectedScriptDir()); len(left) != 0 {
		t.Fatalf("the private key was left in %v", left)
	}
	ta.mustRun(t, "lcm", "neutralise")
	if ta.lcm.s.CertificateID != thumb || loadState(t, ta).LCMPrevious.CertificateID != "AA" {
		t.Fatalf("LCM = %q, saved = %q", ta.lcm.s.CertificateID, loadState(t, ta).LCMPrevious.CertificateID)
	}
	ta.mustRun(t, "cert", "install") // again: the same certificate
	if currentThumb(t, ta) != thumb {
		t.Fatal("the certificate changed")
	}
	ta.mustRun(t, "lcm", "restore")
	if ta.lcm.restored.CertificateID != "AA" {
		t.Fatalf("restored = %+v", ta.lcm.restored)
	}
	if err := ta.removeCert(); err != nil || f.calls[len(f.calls)-1] != "-Remove" || loadState(t, ta).WindowsCert != "" {
		t.Fatalf("remove: err = %v, calls = %v", err, f.calls)
	}
}

// TestCertChangesOnANeutralLcm: an upgrade gives the certificate to an LCM that is
// already neutral, and keeps the settings saved at the migration and the history.
func TestCertChangesOnANeutralLcm(t *testing.T) {
	ta, _ := certApp(t)
	prev := pullLCM()
	if err := ta.stateStore().Update(func(s *state.State) error {
		s.LCMPrevious = &prev
		s.Configs = map[string]state.ConfigState{"web": {Checksum: "abc"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	ta.mustRun(t, "cert", "install")
	ta.mustRun(t, "lcm", "neutralise")
	if ta.lcm.s.CertificateID != currentThumb(t, ta) || ta.lcm.cleans != 0 {
		t.Fatalf("LCM = %+v, cleans = %d", ta.lcm.s, ta.lcm.cleans)
	}
	if got := loadState(t, ta).LCMPrevious; got.RefreshMode != "Pull" {
		t.Fatalf("the saved settings were overwritten: %+v", got)
	}
}

func TestCertOfAnOlderAgent(t *testing.T) {
	ta, f := certApp(t)
	old := oldCertificate(t, ta)
	setEnrolled(t, ta)
	// Without a key the server would refuse another certificate: it is kept.
	ta.mustRun(t, "cert", "install")
	if currentThumb(t, ta) != old || len(f.calls) != 0 || !strings.Contains(ta.stderr.String(), "-KeyFile") {
		t.Fatalf("calls = %v, stderr = %s", f.calls, ta.stderr)
	}
	// Windows refuses the new one: nothing changes.
	f.err = errors.New("access denied")
	if code := ta.Run([]string{"cert", "install", "--renew"}); code != 1 {
		t.Fatalf("code = %d, want 1", code)
	}
	if st := loadState(t, ta); currentThumb(t, ta) != old || !st.Enrolled || st.WindowsCert != "" {
		t.Fatalf("changed after a failure: %+v", st)
	}
	// With a key: replaced, and the service registers again if the command cannot.
	f.err = nil
	ta.mustRun(t, "cert", "install", "--renew")
	st := loadState(t, ta)
	if thumb := currentThumb(t, ta); thumb == old || st.WindowsCert != thumb || st.Enrolled || st.AgentID != "id" {
		t.Fatalf("not replaced: %+v", st)
	}
	// A good certificate is not replaced, even with --renew.
	setEnrolled(t, ta)
	ta.mustRun(t, "cert", "install", "--renew")
	if !loadState(t, ta).Enrolled || currentThumb(t, ta) != st.WindowsCert {
		t.Fatal("a good certificate was replaced")
	}
}

func writeOldPair(t *testing.T, dir string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{SerialNumber: big.NewInt(7), NotAfter: time.Now().Add(200 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "agent.cer"), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	writeFile(t, filepath.Join(dir, "agent.key"), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})))
}
