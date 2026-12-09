package auth

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestValidateSAMLMetadataURL_ValidHTTPS(t *testing.T) {
	if err := ValidateSAMLMetadataURL("https://idp.example.com/metadata.xml"); err != nil {
		t.Fatalf("expected valid HTTPS URL to pass, got %v", err)
	}
	if err := ValidateSAMLMetadataURL("https://idp.example.com:8443/saml/metadata"); err != nil {
		t.Fatalf("expected valid HTTPS URL with port to pass, got %v", err)
	}
}

func TestValidateSAMLMetadataURL_RejectsHTTP(t *testing.T) {
	if err := ValidateSAMLMetadataURL("http://idp.example.com/metadata.xml"); err == nil {
		t.Fatal("expected an HTTP metadata URL to be rejected (fail-closed)")
	}
}

func TestValidateSAMLMetadataURL_RejectsEmptyHost(t *testing.T) {
	if err := ValidateSAMLMetadataURL("https:///metadata.xml"); err == nil {
		t.Fatal("expected a URL without a host to be rejected")
	}
}

func TestValidateSAMLMetadataURL_RejectsMalformed(t *testing.T) {
	if err := ValidateSAMLMetadataURL("::not a url::"); err == nil {
		t.Fatal("expected a malformed URL to be rejected")
	}
}

func TestValidateSAMLMetadataURL_RejectsEmpty(t *testing.T) {
	// An empty URL has no https scheme and no host: fail-closed.
	if err := ValidateSAMLMetadataURL(""); err == nil {
		t.Fatal("expected an empty metadata URL to be rejected")
	}
}

func TestNewMetadataHTTPClient_RejectsNonHTTPSRedirect(t *testing.T) {
	origin, _ := url.Parse("https://idp.example.com/metadata.xml")
	client := newMetadataHTTPClient(origin)
	via := []*http.Request{{URL: mustURL(t, "https://idp.example.com/metadata.xml")}}
	// A redirect to an HTTPS URL on the same host is allowed.
	req := &http.Request{URL: mustURL(t, "https://idp.example.com/other.xml")}
	if err := client.CheckRedirect(req, via); err != nil {
		t.Fatalf("expected same-host HTTPS redirect to be allowed, got %v", err)
	}
	// A redirect that downgrades to HTTP is rejected.
	reqHTTP := &http.Request{URL: mustURL(t, "http://idp.example.com/other.xml")}
	if err := client.CheckRedirect(reqHTTP, via); err == nil {
		t.Fatal("expected an HTTPS→HTTP downgrade redirect to be rejected")
	}
	// A redirect to a different host is rejected.
	reqOther := &http.Request{URL: mustURL(t, "https://evil.example.com/other.xml")}
	if err := client.CheckRedirect(reqOther, via); err == nil {
		t.Fatal("expected a cross-host redirect to be rejected")
	}
	if !strings.Contains(errOrEmpty(client.CheckRedirect(reqHTTP, via)), "HTTPS") {
		t.Fatalf("expected the downgrade error to mention HTTPS, got %q", errOrEmpty(client.CheckRedirect(reqHTTP, via)))
	}
}

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatalf("parse %q: %v", s, err)
	}
	return u
}

func errOrEmpty(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
