package auth

import (
	"crypto/tls"
	"net/http"
	"testing"
)

func TestRequestIsSecure_DirectTLS(t *testing.T) {
	r := &http.Request{TLS: &tls.ConnectionState{}}
	if !RequestIsSecure(r, nil) {
		t.Error("expected secure for a direct TLS connection")
	}
}

func TestRequestIsSecure_PlainHTTP(t *testing.T) {
	// Plain HTTP, no trusted proxy configured.
	r := &http.Request{RemoteAddr: "10.0.0.5:1234"}
	if RequestIsSecure(r, nil) {
		t.Error("expected NOT secure for plain HTTP with no trusted proxy")
	}
}

func TestRequestIsSecure_ForwardedHTTPSFromUntrustedPeerIgnored(t *testing.T) {
	// X-Forwarded-Proto: https only counts when the direct peer is a trusted
	// proxy; otherwise the header is ignored (anti-spoofing).
	r := &http.Request{
		RemoteAddr: "203.0.113.5:1234",
		Header:     http.Header{"X-Forwarded-Proto": {"https"}},
	}
	if RequestIsSecure(r, []string{"10.0.0.0/8"}) {
		t.Error("expected NOT secure: peer is not a trusted proxy")
	}
}

func TestRequestIsSecure_TrustedProxyForwardedHTTPS(t *testing.T) {
	r := &http.Request{
		RemoteAddr: "10.0.0.7:9999",
		Header:     http.Header{"X-Forwarded-Proto": {"https"}},
	}
	if !RequestIsSecure(r, []string{"10.0.0.0/8"}) {
		t.Error("expected secure when a trusted proxy forwards https")
	}
}

func TestRequestIsSecure_ForwardedProtoList(t *testing.T) {
	// X-Forwarded-Proto may carry a chain; the leftmost value is the original
	// scheme the client used.
	r := &http.Request{
		RemoteAddr: "10.0.0.7:9999",
		Header:     http.Header{"X-Forwarded-Proto": {"https, http"}},
	}
	if !RequestIsSecure(r, []string{"10.0.0.0/8"}) {
		t.Error("expected secure when a trusted proxy forwards https in a chain")
	}
}
