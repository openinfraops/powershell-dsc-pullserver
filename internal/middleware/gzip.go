package middleware

import (
	"compress/gzip"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// Gzip returns a middleware that gzips the response body when the client
// advertises gzip support (Accept-Encoding: gzip) and the response is a
// compressible media type. It is applied to the Web UI/API handler so the
// vendored CSS/JS and the API JSON are transferred compressed instead of in
// full (the AdminLTE CSS drops from ~1.4 MB to a few hundred KB, which matters
// most on the first page load).
//
// Respected edge cases:
//   - Already-encoded responses (a handler sets Content-Encoding) are never
//     double-compressed.
//   - Bodyless statuses (204/304) and HEAD requests are passed through.
//   - Range requests are passed through, because compressing a partial response
//     would break byte-range semantics.
//   - Binary / already-compressed media types (images, fonts, zips, rich media)
//     are not gzipped: it wastes CPU and can even inflate the payload.
func Gzip() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// HEAD carries no body (a compressed HEAD would advertise a length
			// that the matching GET does not send), and Range/If-Range must
			// keep byte offsets intact, so neither is rewritten.
			if r.Method == http.MethodHead || r.Header.Get("Range") != "" || !acceptsGzip(r) {
				next.ServeHTTP(w, r)
				return
			}
			gw := &gzipResponseWriter{ResponseWriter: w}
			defer gw.Close()
			next.ServeHTTP(gw, r)
		})
	}
}

// acceptsGzip reports whether the client indicated it accepts gzip encoding
// (and did not set a q=0 for it).
func acceptsGzip(r *http.Request) bool {
	for _, part := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		token := part
		q := 1.0
		if i := strings.Index(part, ";"); i >= 0 {
			token = strings.TrimSpace(part[:i])
			q = qualityValue(part[i+1:])
		}
		if strings.EqualFold(token, "gzip") || strings.EqualFold(token, "x-gzip") {
			return q > 0
		}
	}
	return false
}

// qualityValue extracts the q weight from a set of media-type parameters such
// as "q=0.5" or "q=0". It returns 1.0 when no q parameter is present.
func qualityValue(params string) float64 {
	for _, p := range strings.Split(params, ";") {
		p = strings.TrimSpace(p)
		if !strings.HasPrefix(p, "q=") {
			continue
		}
		if f, err := strconv.ParseFloat(strings.TrimSpace(p[2:]), 64); err == nil {
			return f
		}
	}
	return 1.0
}

// isCompressibleMediaType reports whether a Content-Type (with optional
// parameters) is worth gzipping. Text and structured data (CSS, JS, JSON, XML,
// SVG) compress well; binary and already-compressed formats (images, fonts,
// zips, rich media) do not, so they are left untouched.
func isCompressibleMediaType(contentType string) bool {
	ct := strings.TrimSpace(strings.ToLower(contentType))
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	if ct == "" {
		return false
	}
	if strings.HasPrefix(ct, "text/") {
		return true
	}
	switch ct {
	case "application/json",
		"application/javascript",
		"application/x-javascript",
		"application/xml",
		"application/xhtml+xml",
		"application/ld+json",
		"application/manifest+json",
		"application/wasm",
		"image/svg+xml":
		return true
	}
	return false
}

// gzipResponseWriter wraps an http.ResponseWriter and gzips the body only when
// the response turns out to be a compressible media type. The gzip writer is
// created lazily at WriteHeader, so responses that set no body (redirects,
// 4xx/5xx with headers only) and non-compressible bodies pass through.
type gzipResponseWriter struct {
	http.ResponseWriter
	w        io.Writer // where the body bytes go (raw writer, or gzip.Writer once active)
	gz       *gzip.Writer
	started  bool
	compress bool
}

func (g *gzipResponseWriter) WriteHeader(code int) {
	if g.started {
		g.ResponseWriter.WriteHeader(code)
		return
	}
	g.started = true

	h := g.Header()
	_, alreadyEncoded := h["Content-Encoding"]
	if code < 200 || code == http.StatusNoContent || code == http.StatusNotModified ||
		alreadyEncoded || !isCompressibleMediaType(h.Get("Content-Type")) {
		g.w = g.ResponseWriter
		g.ResponseWriter.WriteHeader(code)
		return
	}

	g.compress = true
	h.Set("Content-Encoding", "gzip")
	// The compressed body has a different length, so the handler's Content-Length
	// no longer applies.
	h.Del("Content-Length")
	vary := h.Get("Vary")
	if vary == "" {
		h.Set("Vary", "Accept-Encoding")
	} else if !strings.Contains(vary, "Accept-Encoding") {
		h.Set("Vary", vary+", Accept-Encoding")
	}
	g.gz = gzip.NewWriter(g.ResponseWriter)
	g.w = g.gz
	g.ResponseWriter.WriteHeader(code)
}

func (g *gzipResponseWriter) Write(p []byte) (int, error) {
	if !g.started {
		// The handler wrote a body without an explicit WriteHeader; assume 200
		// and let WriteHeader apply the compression decision.
		g.WriteHeader(http.StatusOK)
	}
	return g.w.Write(p)
}

// Flush forwards to the underlying writer so streaming handlers (for example a
// server-sent event or a long poll) keep working. It implements http.Flusher.
func (g *gzipResponseWriter) Flush() {
	if g.gz != nil {
		_ = g.gz.Flush()
	}
	if f, ok := g.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Close finalizes the gzip stream (writing the trailer) after the handler
// returns. It is a no-op for non-compressed responses.
func (g *gzipResponseWriter) Close() error {
	if g.gz != nil {
		return g.gz.Close()
	}
	return nil
}
