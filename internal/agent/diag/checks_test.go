package diag

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/lcm"
)

// run executes a probe and returns its Result. The checks always return a
// Result with a nil error; the error slot is reserved for framework/panic
// handling in Diagnoser.Run.
func run(p Probe) Result {
	r, _ := p(context.Background())
	return r
}

// --- fake readers ---

type fakeProxy struct {
	facts ProxyFacts
	err   error
}

func (f fakeProxy) Read(context.Context) (ProxyFacts, error) { return f.facts, f.err }

type fakeEventLog struct {
	msgs []string
	err  error
}

func (f fakeEventLog) Read(context.Context, int) ([]string, error) { return f.msgs, f.err }

type fakeDisk struct {
	free uint64
	err  error
}

func (f fakeDisk) FreeBytes(string) (uint64, error) { return f.free, f.err }

type fakeDoer struct {
	resp *http.Response
	err  error
}

func (f fakeDoer) Do(context.Context, *http.Request) (*http.Response, error) { return f.resp, f.err }

// --- D1 LCM ---

func TestLcmCheck(t *testing.T) {
	rep := run(lcmCheck(func(context.Context) (lcm.Settings, error) {
		return lcm.Settings{ConfigurationMode: "ApplyOnly", RefreshMode: "Push", CertificateID: "AAA"}, nil
	}))
	if rep.Status != StatusOK || !strings.Contains(rep.Details, "mode=ApplyOnly") {
		t.Fatalf("D1 = %+v", rep)
	}
}

func TestLcmCheckReadErrorIsFail(t *testing.T) {
	rep := run(lcmCheck(func(context.Context) (lcm.Settings, error) { return lcm.Settings{}, errors.New("no lcm") }))
	if rep.Status != StatusFail {
		t.Fatalf("D1 read error status = %q, want fail", rep.Status)
	}
}

// --- D2 proxy ---

func TestProxyCheckNone(t *testing.T) {
	rep := run(proxyCheck(fakeProxy{facts: ProxyFacts{}}, ""))
	if rep.Status != StatusOK || !strings.Contains(rep.Summary, "no proxy") {
		t.Fatalf("D2 none = %+v", rep)
	}
}

func TestProxyCheckDiffers(t *testing.T) {
	rep := run(proxyCheck(fakeProxy{facts: ProxyFacts{WinHTTP: "http://a:8080", PerUser: "http://b:8080"}}, ""))
	if rep.Status != StatusWarn || !strings.Contains(rep.Summary, "differ") {
		t.Fatalf("D2 differs = %+v", rep)
	}
}

func TestProxyCheckConfigured(t *testing.T) {
	rep := run(proxyCheck(fakeProxy{facts: ProxyFacts{PerUser: "http://p:3128"}}, "http://p:3128"))
	if rep.Status != StatusOK || !strings.Contains(rep.Summary, "proxy configured") {
		t.Fatalf("D2 configured = %+v", rep)
	}
}

func TestProxyCheckReaderErrorIsWarn(t *testing.T) {
	rep := run(proxyCheck(fakeProxy{err: errors.New("no reg")}, ""))
	if rep.Status != StatusWarn {
		t.Fatalf("D2 reader error status = %q, want warn", rep.Status)
	}
}

// --- D3 connectivity ---

func TestConnectivityCheckOK(t *testing.T) {
	rep := run(connectivityCheck("https://x.example", fakeDoer{resp: &http.Response{StatusCode: 200}}))
	if rep.Status != StatusOK || !strings.Contains(rep.Details, "200") {
		t.Fatalf("D3 ok = %+v", rep)
	}
}

func TestConnectivityCheckUnreachable(t *testing.T) {
	rep := run(connectivityCheck("https://x.example", fakeDoer{err: errors.New("dial tcp: refused")}))
	if rep.Status != StatusFail {
		t.Fatalf("D3 unreachable status = %q", rep.Status)
	}
}

func TestConnectivityCheckEmptyURL(t *testing.T) {
	rep := run(connectivityCheck("", fakeDoer{resp: &http.Response{StatusCode: 200}}))
	if rep.Status != StatusFail {
		t.Fatalf("D3 empty url status = %q", rep.Status)
	}
}

// --- D4 certificate ---

func TestCertCheckValid(t *testing.T) {
	cert, signer := makeCert(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}, rsaKey)
	rep := run(certCheck(func() (tls.Certificate, crypto.Signer, error) { return cert, signer, nil }, thumbprint(mustLeaf(t, cert))))
	if rep.Status != StatusOK {
		t.Fatalf("D4 valid = %+v", rep)
	}
}

func TestCertCheckExpired(t *testing.T) {
	cert, signer := makeCert(t, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour), nil, rsaKey)
	rep := run(certCheck(func() (tls.Certificate, crypto.Signer, error) { return cert, signer, nil }, ""))
	if rep.Status != StatusFail {
		t.Fatalf("D4 expired status = %q", rep.Status)
	}
}

func TestCertCheckNoPrivateKey(t *testing.T) {
	cert, _ := makeCert(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), nil, rsaKey)
	rep := run(certCheck(func() (tls.Certificate, crypto.Signer, error) { return cert, nil, nil }, ""))
	if rep.Status != StatusFail {
		t.Fatalf("D4 no key status = %q", rep.Status)
	}
}

func TestCertCheckThumbprintMismatch(t *testing.T) {
	cert, signer := makeCert(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), nil, rsaKey)
	rep := run(certCheck(func() (tls.Certificate, crypto.Signer, error) { return cert, signer, nil }, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"))
	if rep.Status != StatusWarn || !strings.Contains(rep.Summary, "thumbprint differs") {
		t.Fatalf("D4 mismatch = %+v", rep)
	}
}

func TestCertCheckNotRSA(t *testing.T) {
	cert, signer := makeCert(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), nil, ecdsaKey)
	rep := run(certCheck(func() (tls.Certificate, crypto.Signer, error) { return cert, signer, nil }, ""))
	if rep.Status != StatusWarn || !strings.Contains(rep.Summary, "not RSA") {
		t.Fatalf("D4 ecdsa = %+v", rep)
	}
}

// --- D5 reboot ---

func TestRebootCheckPending(t *testing.T) {
	rep := run(rebootCheck(func(context.Context) (bool, error) { return true, nil }))
	if rep.Status != StatusWarn || !strings.Contains(rep.Summary, "pending") {
		t.Fatalf("D5 pending = %+v", rep)
	}
}

func TestRebootCheckNone(t *testing.T) {
	rep := run(rebootCheck(func(context.Context) (bool, error) { return false, nil }))
	if rep.Status != StatusOK {
		t.Fatalf("D5 none = %+v", rep)
	}
}

// --- D6 event log ---

func TestEventLogCheckErrors(t *testing.T) {
	rep := run(eventLogCheck(fakeEventLog{msgs: []string{"err1", "err2"}}))
	if rep.Status != StatusWarn || !strings.Contains(rep.Details, "err1") {
		t.Fatalf("D6 errors = %+v", rep)
	}
}

func TestEventLogCheckNone(t *testing.T) {
	rep := run(eventLogCheck(fakeEventLog{}))
	if rep.Status != StatusOK {
		t.Fatalf("D6 none = %+v", rep)
	}
}

func TestEventLogCheckUnavailable(t *testing.T) {
	rep := run(eventLogCheck(fakeEventLog{err: errors.New("no channel")}))
	if rep.Status != StatusWarn {
		t.Fatalf("D6 unavailable = %+v", rep)
	}
}

// --- D7 self check ---

func TestSelfCheckOK(t *testing.T) {
	now := time.Now()
	d := Deps{
		ServerURL: "https://x.example",
		HTTP: fakeDoer{resp: &http.Response{
			StatusCode: 200,
			Header:     http.Header{"Date": {now.UTC().Format(http.TimeFormat)}},
		}},
		Readers: ReaderSet{Disk: fakeDisk{free: 1024 * 1024 * 1024}}, // 1 GiB
		DataDir: "C:\\ProgramData\\DscAgent",
		Now:     func() time.Time { return now },
	}
	rep := run(selfCheck(d))
	if rep.Status != StatusOK {
		t.Fatalf("D7 ok = %+v", rep)
	}
}

func TestSelfCheckEmptyURLWarns(t *testing.T) {
	rep := run(selfCheck(Deps{ServerURL: "", Readers: ReaderSet{Disk: fakeDisk{free: 1 << 30}}}))
	if rep.Status != StatusWarn || !strings.Contains(rep.Details, "server_url empty") {
		t.Fatalf("D7 empty url = %+v", rep)
	}
}

func TestSelfCheckLowDiskWarns(t *testing.T) {
	rep := run(selfCheck(Deps{ServerURL: "https://x.example", Readers: ReaderSet{Disk: fakeDisk{free: 10 * 1024 * 1024}}, DataDir: "d"}))
	if rep.Status != StatusWarn || !strings.Contains(rep.Details, "low disk") {
		t.Fatalf("D7 low disk = %+v", rep)
	}
}

func TestSelfCheckClockSkewWarns(t *testing.T) {
	now := time.Now()
	skewed := now.Add(30 * time.Minute)
	d := Deps{
		ServerURL: "https://x.example",
		HTTP: fakeDoer{resp: &http.Response{
			StatusCode: 200,
			Header:     http.Header{"Date": {skewed.UTC().Format(http.TimeFormat)}},
		}},
		Readers: ReaderSet{Disk: fakeDisk{free: 1 << 30}},
		DataDir: "d",
		Now:     func() time.Time { return now },
	}
	rep := run(selfCheck(d))
	if rep.Status != StatusWarn || !strings.Contains(rep.Details, "clock skew") {
		t.Fatalf("D7 skew = %+v", rep)
	}
}

// --- certificate helper ---

type keyKind int

const (
	rsaKey keyKind = iota
	ecdsaKey
)

func makeCert(t *testing.T, notBefore, notAfter time.Time, ekus []x509.ExtKeyUsage, kind keyKind) (tls.Certificate, crypto.Signer) {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "dsc-agent"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		ExtKeyUsage:           ekus,
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 311, 80, 1}},
	}
	switch kind {
	case ecdsaKey:
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate ecdsa key: %v", err)
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatalf("create ecdsa cert: %v", err)
		}
		leaf, _ := x509.ParseCertificate(der)
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, key
	default:
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("generate rsa key: %v", err)
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatalf("create rsa cert: %v", err)
		}
		leaf, _ := x509.ParseCertificate(der)
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, key
	}
}

func mustLeaf(t *testing.T, c tls.Certificate) *x509.Certificate {
	t.Helper()
	if c.Leaf != nil {
		return c.Leaf
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	return leaf
}
