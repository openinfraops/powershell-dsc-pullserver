package auth

import (
	"net"
	"net/http"
	"net/url"
	"strings"
)

// isStateChangingMethod reports whether a request method modifies server state
// and therefore requires cross-origin protection when it is authenticated via a
// browser cookie.
func isStateChangingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

// verifySameOriginRequest enforces that a state-changing request authenticated
// via a browser cookie comes from the same host as the server. It checks the
// Origin header, falling back to Referer. This blocks cross-site request
// forgery — including a cross-origin POST from a sibling origin of the same
// site (e.g. a hostile same-site subdomain), which SameSite=Lax does NOT block.
//
// When neither header is present (non-browser client, or a Referrer-Policy that
// strips it) the request is allowed: browsers always send an Origin header on
// cross-origin and on same-origin POSTs, so the browser CSRF path is always
// covered by this check. Non-browser clients are not CSRF-able because they
// authenticate with an Authorization bearer/API token that a cross-origin page
// cannot supply.
//
// Only the host (and explicit non-default port) is compared, not the scheme:
// the server is commonly behind a TLS-terminating reverse proxy, so the scheme
// the client used (https) cannot be derived reliably from the request itself
// (X-Forwarded-Proto may be absent). The decisive factor for the reported
// same-site-sibling-origin attack is a DIFFERENT HOST, which this check detects.
func verifySameOriginRequest(w http.ResponseWriter, r *http.Request) bool {
	check := r.Header.Get("Origin")
	if check == "" {
		check = r.Header.Get("Referer")
	}
	if check == "" {
		return true
	}
	if sameHost(r, check) {
		return true
	}
	http.Error(w, "Request denied: cross-origin request", http.StatusForbidden)
	return false
}

// sameHost reports whether the given Origin/Referer URL's host matches the host
// the client used to reach the server (r.Host). Default ports (80/443) are
// treated as absent so "https://example.com" and "example.com:443" compare
// equal, but any other explicit port must match exactly.
func sameHost(r *http.Request, ref string) bool {
	u, err := url.Parse(ref)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(normalizeHostPort(u.Host), normalizeHostPort(r.Host))
}

// normalizeHostPort lowercases a host[:port] and drops the default HTTPS/HTTP
// ports (443/80) so they compare equal to the bare hostname.
func normalizeHostPort(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	h, port, err := net.SplitHostPort(host)
	if err != nil {
		return host
	}
	if port == "443" || port == "80" {
		return h
	}
	return h + ":" + port
}

// VerifySameOrigin is the exported form of verifySameOriginRequest. It is used by
// the session-refresh handler as defense-in-depth (the request middleware already
// enforces same-origin for cookie-authenticated state-changing requests), so the
// refresh is protected even when exercised directly.
func VerifySameOrigin(w http.ResponseWriter, r *http.Request) bool {
	return verifySameOriginRequest(w, r)
}
