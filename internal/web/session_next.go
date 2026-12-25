package web

import (
	"net/url"
	"strings"
)

// SafeNext reports whether a `next` redirect target is a safe same-origin
// relative path that only navigates within the console. It is enforced both
// server-side (WebLoginHandler refuses a bad `next`) and client-side (login.js
// uses the same rules) so an attacker cannot turn "Sign in again" into an open
// redirect (a scheme, a protocol-relative URL, backslashes, `javascript:` or a
// path that escapes the /web prefix).
func SafeNext(raw string) bool {
	if raw == "" {
		// No target -> default to the console root.
		return true
	}
	s := raw
	// A browser decodes percent-encoding before resolving a relative URL, so an
	// encoded `//` (open redirect) or backslash must be caught after decoding.
	if decoded, err := url.PathUnescape(raw); err == nil {
		s = decoded
	}
	// Must stay under the console prefix.
	if !strings.HasPrefix(s, "/web") {
		return false
	}
	// No scheme (https://, javascript:), no protocol-relative (//), no backslash
	// (a browser normalizes \ to / and could yield //), no path traversal.
	if strings.Contains(s, "://") {
		return false
	}
	if strings.HasPrefix(s, "//") {
		return false
	}
	if strings.Contains(s, "\\") {
		return false
	}
	if strings.Contains(strings.ToLower(s), "javascript:") {
		return false
	}
	if strings.Contains(s, "..") {
		return false
	}
	return true
}
