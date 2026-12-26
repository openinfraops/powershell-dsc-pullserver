package engine

import (
	"context"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"math/big"
	"os"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// realCMS is what `openssl cms -encrypt -outform DER` writes for a certificate whose
// serial number is 0x1122334455667788.
const realCMS = "MIIBjAYJKoZIhvcNAQcDoIIBfTCCAXkCAQAxggE0MIIBMAIBADAYMAwxCjAIBgNVBAMMAXgCCBEiM0RVZneIMA0GCSqGSIb3DQEBAQUABIIBANCQcfRbG2Fpq8KFndfbX2HMBaZ/6nq+uH79QatibdYZ0yqbtIFIdjZLaA29xWt3CkiP6vDsI5t5BgiezKbS+lBgRuAs6w4b1OtbgabEgap+3vNsemkexW3k6hde9auowgbvvHJ662+Awu2Fw+lD5gUGj77Qbz3pAEVk+C6bl4yz5Kmm0U7n+6zXpLssxZf0gZFBmKBhHLSvxxhusLmmJFGtelf04soIZdUk30koInF9PUsf9VeXJBNyPlWM5kaJQilyR7WRUVc0ki4n+m/SUz3rEL4TrWUn8QPgpzOFWufj5o4XHT9UYjBfjBFMJp27SJEkcvT1SaOGkd4uo7JwwUIwPAYJKoZIhvcNAQcBMB0GCWCGSAFlAwQBKgQQYq4JN90x98EUXnkf7nXe4IAQmec/C5xLdfnLAN5AsAT4wg=="

func mofFor(cms string) []byte {
	return []byte(`instance of MSFT_Credential as $c1ref { Password = "-----BEGIN CMS-----\n` + cms + `\n-----END CMS-----"; UserName = "u"; };`)
}

func TestEncryptedForOther(t *testing.T) {
	ours, other := big.NewInt(0x1122334455667788), big.NewInt(42)
	folded := realCMS[:64] + `\r\n` + realCMS[64:]
	notEnveloped, _ := asn1.Marshal(struct{ A int }{1})
	for name, c := range map[string]struct {
		mof    []byte
		serial *big.Int
		want   bool
	}{
		"ours":           {mofFor(realCMS), ours, false},
		"another":        {mofFor(realCMS), other, true},
		"folded lines":   {mofFor(folded), other, true},
		"UTF-16":         {utf16LE(string(mofFor(realCMS))), other, true},
		"no credential":  {[]byte("// mof"), other, false},
		"not base64":     {mofFor("***"), other, false},
		"unknown format": {mofFor(base64.StdEncoding.EncodeToString(notEnveloped)), other, false},
	} {
		if got := encryptedForOther(c.mof, c.serial); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

// TestRealWindowsMof reads a MOF compiled by Windows PowerShell; the CI gives it.
func TestRealWindowsMof(t *testing.T) {
	path := os.Getenv("DSC_AGENT_MOF_OUT")
	if path == "" {
		t.Skip("DSC_AGENT_MOF_OUT is not set")
	}
	mof, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text, err := os.ReadFile(path + ".serial")
	if err != nil {
		t.Fatal(err)
	}
	serial, ok := new(big.Int).SetString(string(text), 16)
	if !ok {
		t.Fatalf("serial = %q", text)
	}
	if encryptedForOther(mof, serial) || !encryptedForOther(mof, big.NewInt(42)) {
		t.Fatal("the recipient of a real MOF is not recognised")
	}
}

// TestWaitsForItsOwnCredentials: a MOF encrypted for the former certificate is not
// applied, the node is not reported as failed, and the next one is applied.
func TestWaitsForItsOwnCredentials(t *testing.T) {
	pull := &fakePuller{action: actionGet("a"), mof: mofFor(realCMS), mofByConfig: map[string]string{"a": "aa11"}}
	e, script, st := newTestEngineState(t, pull, fresh())
	e.CertSerial = big.NewInt(42)
	if err := e.Run(context.Background()); err == nil || errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("Run: %v, want a run that is not a success", err)
	}
	if script.applyCount != 0 || st.st.LastRun.ErrorCode != "waiting_for_credentials" || st.st.LastRun.Result != state.ResultFailed {
		t.Fatalf("applies = %d, last run = %+v", script.applyCount, st.st.LastRun)
	}
	if pull.report == nil || len(pull.report.Errors) != 0 {
		t.Fatalf("the server must not see a failed node: %+v", pull.report)
	}
	if c := st.st.Configs["a"]; c.LastFailedChecksum != "" {
		t.Fatalf("a failure was recorded: %+v", c)
	}
	e.CertSerial = big.NewInt(0x1122334455667788)
	if err := e.Run(context.Background()); err != nil || script.applyCount != 1 {
		t.Fatalf("own credentials: err = %v, applies = %d", err, script.applyCount)
	}
}
