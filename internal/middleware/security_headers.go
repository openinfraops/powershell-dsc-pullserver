package middleware

import (
	"net/http"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
)

// securityHeadersCSP is a minimal Content-Security-Policy that keeps the admin
// console working as-is. It allows the CDN origins loaded by head.tmpl (and the
// console pages) plus the inline scripts/styles the templates and JavaScript
// rely on, while restricting external script origins, object-src, base-uri,
// form-action, connect-src and frame-ancestors.
const securityHeadersCSP = "default-src 'self'; " +
	"script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdn.datatables.net https://code.jquery.com; " +
	"style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdn.datatables.net https://cdnjs.cloudflare.com; " +
	"font-src 'self' data: https://cdnjs.cloudflare.com; " +
	"img-src 'self' data:; " +
	"connect-src 'self'; " +
	"frame-ancestors 'none'; " +
	"base-uri 'self'; " +
	"form-action 'self'; " +
	"object-src 'none'"

// SecurityHeaders returns a middleware that appends the security headers on
// every response.
//
//   - X-Content-Type-Options: nosniff
//   - X-Frame-Options: DENY (also enforced via CSP frame-ancestors 'none')
//   - Content-Security-Policy: the minimal policy above
//   - Strict-Transport-Security: emitted only when the client-facing scheme is
//     HTTPS (direct TLS, or a trusted load balancer / reverse proxy forwarding
//     X-Forwarded-Proto: https), so HSTS is never sent over plain HTTP where
//     browsers ignore it.
//
// trustedProxies is the web_ui.trusted_proxies list used to recognize a
// TLS-terminating load balancer / reverse proxy.
func SecurityHeaders(trustedProxies []string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("Content-Security-Policy", securityHeadersCSP)
			if auth.RequestIsSecure(r, trustedProxies) {
				w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
			}
			next.ServeHTTP(w, r)
		})
	}
}
