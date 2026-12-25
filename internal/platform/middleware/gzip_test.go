package middleware

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestIsCompressibleMediaType(t *testing.T) {
	compressible := []string{
		"text/css; charset=utf-8",
		"text/html; charset=utf-8",
		"application/json",
		"application/javascript",
		"image/svg+xml",
		"text/plain",
	}
	for _, ct := range compressible {
		if !isCompressibleMediaType(ct) {
			t.Errorf("isCompressibleMediaType(%q) = false, want true", ct)
		}
	}
	notCompressible := []string{
		"image/png",
		"font/woff2",
		"font/woff",
		"application/zip",
		"application/octet-stream",
		"",
		"video/mp4",
	}
	for _, ct := range notCompressible {
		if isCompressibleMediaType(ct) {
			t.Errorf("isCompressibleMediaType(%q) = true, want false", ct)
		}
	}
}

func TestAcceptsGzip(t *testing.T) {
	cases := []struct {
		header string
		want   bool
	}{
		{"gzip", true},
		{"gzip, deflate, br", true},
		{"GZIP", true},
		{"gzip;q=0.5", true},
		{"gzip;q=0", false},
		{"deflate, br", false},
		{"", false},
		{"*", false}, // wildcard alone is not treated as an explicit gzip offer
	}
	for _, c := range cases {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Accept-Encoding", c.header)
		if got := acceptsGzip(r); got != c.want {
			t.Errorf("acceptsGzip(%q) = %v, want %v", c.header, got, c.want)
		}
	}
}

// TestGzipCompressesCompressible verifies a compressible response (CSS) is
// gzipped when the client accepts it, and that the body round-trips.
func TestGzipCompressesCompressible(t *testing.T) {
	body := "body { background: red; }\n" // repeated to exceed any perceived floor
	for i := 0; i < 3; i++ {
		body += body
	}
	handler := Gzip()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Content-Length", "1000") // must be stripped when gzipping
		_, _ = w.Write([]byte(body))
	}))
	req := httptest.NewRequest(http.MethodGet, "/web/style.css", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if got := rec.Header().Get("Content-Encoding"); got != "gzip" {
		t.Fatalf("Content-Encoding = %q, want gzip", got)
	}
	if rec.Header().Get("Content-Length") != "" {
		t.Errorf("Content-Length not stripped, got %q", rec.Header().Get("Content-Length"))
	}
	if vary := rec.Header().Get("Vary"); vary != "Accept-Encoding" {
		t.Errorf("Vary = %q, want Accept-Encoding", vary)
	}
	gz, err := gzip.NewReader(bytes.NewReader(rec.Body.Bytes()))
	if err != nil {
		t.Fatalf("open gzip body: %v", err)
	}
	got, err := io.ReadAll(gz)
	if err != nil {
		t.Fatalf("read gzip body: %v", err)
	}
	if string(got) != body {
		t.Errorf("round-tripped body mismatch: got %d bytes want %d bytes", len(got), len(body))
	}
}

// TestGzipSkipsBinary verifies a non-compressible media type is not gzipped.
func TestGzipSkipsBinary(t *testing.T) {
	body := []byte{0x89, 0x50, 0x4e, 0x47} // PNG magic
	handler := Gzip()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(body)
	}))
	req := httptest.NewRequest(http.MethodGet, "/web/logo.png", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if got := rec.Header().Get("Content-Encoding"); got != "" {
		t.Errorf("Content-Encoding = %q, want empty for binary", got)
	}
	if !bytes.Equal(rec.Body.Bytes(), body) {
		t.Errorf("binary body was modified")
	}
}

// TestGzipSkipsWhenNotAccepted verifies the body is left alone when the client
// does not offer gzip.
func TestGzipSkipsWhenNotAccepted(t *testing.T) {
	body := "plain text body"
	handler := Gzip()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(body))
	}))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if got := rec.Header().Get("Content-Encoding"); got != "" {
		t.Errorf("Content-Encoding = %q, want empty when not offered", got)
	}
	if rec.Body.String() != body {
		t.Errorf("body = %q, want %q", rec.Body.String(), body)
	}
}

// TestGzipSkipsHead verifies a HEAD request is never rewritten.
func TestGzipSkipsHead(t *testing.T) {
	handler := Gzip()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css")
		w.Header().Set("Content-Length", "5")
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodHead, "/web/style.css", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if got := rec.Header().Get("Content-Encoding"); got != "" {
		t.Errorf("HEAD Content-Encoding = %q, want empty", got)
	}
	if rec.Header().Get("Content-Length") != "5" {
		t.Errorf("HEAD Content-Length = %q, want preserved 5", rec.Header().Get("Content-Length"))
	}
}

// TestGzipSkipsRange verifies a Range request is passed through so byte offsets
// stay intact.
func TestGzipSkipsRange(t *testing.T) {
	handler := Gzip()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css")
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write([]byte("abcdefghij"))
	}))
	req := httptest.NewRequest(http.MethodGet, "/web/style.css", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("Range", "bytes=0-3")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if got := rec.Header().Get("Content-Encoding"); got != "" {
		t.Errorf("Range Content-Encoding = %q, want empty", got)
	}
	if rec.Body.String() != "abcdefghij" {
		t.Errorf("Range body = %q, want untouched", rec.Body.String())
	}
}
