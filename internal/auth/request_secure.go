package auth

import (
	"net/http"
	"strings"
)

// RequestIsSecure reports whether the client-facing scheme of the request is
// HTTPS, so that HSTS (Strict-Transport-Security) can be emitted only when the
// browser actually reached the server over TLS.
//
// Two cases count as secure:
//  1. the direct connection to the server is TLS (r.TLS != nil), or
//  2. the direct peer is a trusted reverse proxy (web_ui.trusted_proxies) that
//     forwarded X-Forwarded-Proto: https (TLS terminated at a load balancer or
//     reverse proxy in front of the server).
//
// X-Forwarded-Proto is only ever trusted when the direct peer is a trusted
// proxy; otherwise the header is ignored (anti-spoofing), so an external client
// cannot force the server to emit HSTS over plain HTTP.
func RequestIsSecure(r *http.Request, trustedProxies []string) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	peer := peerIP(r.RemoteAddr)
	if !isTrustedProxy(peer, trustedProxies) {
		return false
	}
	return strings.EqualFold(firstForwardedProto(r), "https")
}

// firstForwardedProto returns the leftmost (original) scheme of the
// X-Forwarded-Proto header, lowercased. A value is only meaningful when the
// direct peer is trusted; callers must enforce that.
func firstForwardedProto(r *http.Request) string {
	v := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))
	if v == "" {
		return ""
	}
	v = strings.Split(v, ",")[0]
	return strings.TrimSpace(strings.ToLower(v))
}
