package netclient

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// serverCA writes the httptest TLS server's certificate to a PEM file so the
// client can trust it (no InsecureSkipVerify anywhere).
func serverCA(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	cert := srv.Certificate()
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}
	return path
}

func newTestClient(t *testing.T, srv *httptest.Server, mutate func(*Options)) *Client {
	t.Helper()
	opts := Options{
		CAFile:          serverCA(t, srv),
		ConnectTimeout:  2 * time.Second,
		ResponseTimeout: 3 * time.Second,
		Retry:           RetryOptions{MaxRetries: 2, BaseBackoff: 5 * time.Millisecond, MaxBackoff: 50 * time.Millisecond, Jitter: 0.1},
	}
	if mutate != nil {
		mutate(&opts)
	}
	c, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c
}

func TestTLSHandshake(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()
	c := newTestClient(t, srv, func(o *Options) { o.UserAgent = "dsc-agent/dev" })
	req, err := http.NewRequest(http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := c.Do(context.Background(), req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
}

func TestTLSBelow12Rejected(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}
	srv.StartTLS()
	defer srv.Close()
	c := newTestClient(t, srv, nil)
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	resp, err := c.Do(context.Background(), req)
	if err == nil {
		resp.Body.Close()
		t.Fatalf("Do succeeded against a TLS1.0/1.1-only server; client must reject it")
	}
}

func TestSizeLimit(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, strings.Repeat("x", 4096))
	}))
	defer srv.Close()
	c := newTestClient(t, srv, func(o *Options) { o.MaxResponseBytes = 1024 })
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	resp, err := c.Do(context.Background(), req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	if _, err := c.ReadBody(context.Background(), resp); err != ErrTooLarge {
		t.Fatalf("ReadBody = %v, want ErrTooLarge", err)
	}
}

// TestReadBodyChunked verifies a chunked response (ContentLength == -1) is read
// in full, not silently truncated to zero bytes (review S4).
func TestReadBodyChunked(t *testing.T) {
	payload := strings.Repeat("chunked-", 100)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush() // force chunked encoding (no Content-Length)
		io.WriteString(w, payload)
	}))
	defer srv.Close()
	c := newTestClient(t, srv, func(o *Options) { o.MaxResponseBytes = 1 << 20 })
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	resp, err := c.Do(context.Background(), req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	if resp.ContentLength != -1 {
		t.Fatalf("ContentLength = %d, want -1 (chunked)", resp.ContentLength)
	}
	data, err := c.ReadBody(context.Background(), resp)
	if err != nil {
		t.Fatalf("ReadBody: %v", err)
	}
	if string(data) != payload {
		t.Fatalf("body = %d bytes, want %d", len(data), len(payload))
	}
}

// TestReadBodyOversizeBody verifies a body that grows beyond the limit is
// rejected even when the header lies about the length.
func TestReadBodyOversizeBody(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, strings.Repeat("y", 2048))
	}))
	defer srv.Close()
	c := newTestClient(t, srv, func(o *Options) { o.MaxResponseBytes = 1024 })
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	resp, err := c.Do(context.Background(), req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	if _, err := c.ReadBody(context.Background(), resp); err != ErrTooLarge {
		t.Fatalf("ReadBody = %v, want ErrTooLarge", err)
	}
}

// TestReadBodyLyingContentLength verifies a header that claims a length over the
// limit is rejected immediately (fail closed) without reading the body.
func TestReadBodyLyingContentLength(t *testing.T) {
	claimed := int64(1 << 30) // 1 GiB claimed
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1073741824")
		io.WriteString(w, "small")
	}))
	defer srv.Close()
	c := newTestClient(t, srv, func(o *Options) { o.MaxResponseBytes = 1024 })
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	resp, err := c.Do(context.Background(), req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	if resp.ContentLength != claimed {
		t.Fatalf("ContentLength = %d, want %d", resp.ContentLength, claimed)
	}
	if _, err := c.ReadBody(context.Background(), resp); err != ErrTooLarge {
		t.Fatalf("ReadBody = %v, want ErrTooLarge", err)
	}
}

// TestReadBodyBodyTimeout verifies a body that stalls past the body deadline is
// cancelled (the header arrives, but the body never finishes). It uses a fake
// blocking body so the test is deterministic and does not hinge on a server
// handler that would block Close().
func TestReadBodyBodyTimeout(t *testing.T) {
	c, err := New(Options{
		MaxResponseBytes: 1 << 20,
		BodyTimeout:      200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	body := &blockingBody{done: make(chan struct{})}
	resp := &http.Response{Body: body, ContentLength: 0}
	start := time.Now()
	_, err = c.ReadBody(context.Background(), resp)
	if err == nil {
		t.Fatalf("ReadBody = nil, want a deadline error")
	}
	if time.Since(start) > time.Second {
		t.Fatalf("ReadBody took too long: %v", time.Since(start))
	}
}

// blockingBody is an io.ReadCloser whose Read blocks until Close is called (the
// client cancels a stalled read by closing the body). Used to test the body
// deadline without a real HTTP server.
type blockingBody struct {
	done     chan struct{}
	closeOne sync.Once
}

func (b *blockingBody) Read(p []byte) (int, error) {
	<-b.done // block until the deadline cancels the read
	return 0, errors.New("body closed by deadline")
}

func (b *blockingBody) Close() error {
	b.closeOne.Do(func() { close(b.done) })
	return nil
}

func TestResponseTimeout(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		w.WriteHeader(200)
	}))
	defer srv.Close()
	c := newTestClient(t, srv, func(o *Options) { o.ResponseTimeout = 50 * time.Millisecond })
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	if _, err := c.Do(context.Background(), req); err == nil {
		t.Fatalf("Do succeeded despite response timeout")
	}
}

func TestRetryOn500(t *testing.T) {
	var n int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&n, 1) < 3 {
			w.WriteHeader(500)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()
	c := newTestClient(t, srv, nil)
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	resp, err := c.Do(context.Background(), req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
}

func TestRetryGivesUp(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
	}))
	defer srv.Close()
	c := newTestClient(t, srv, nil)
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	if _, err := c.Do(context.Background(), req); err == nil {
		t.Fatalf("Do succeeded against a persistently failing server")
	}
}

func TestProxyFuncNoProxy(t *testing.T) {
	if got := proxyFunc("", nil); got != nil {
		t.Fatalf("proxyFunc('') must return nil (no proxy)")
	}
}

func TestProxyFuncRoutingAndBypass(t *testing.T) {
	pf := proxyFunc("http://proxy:8080", []string{"<local>", "*.internal"})
	proxyURL := &url.URL{Scheme: "http", Host: "proxy:8080"}
	mk := func(host string) *http.Request {
		r, _ := http.NewRequest(http.MethodGet, "https://"+host+"/x", nil)
		return r
	}
	if got, _ := pf(mk("server.example.com")); got.String() != proxyURL.String() {
		t.Fatalf("proxy for external = %v", got)
	}
	if got, _ := pf(mk("localhost")); got != nil {
		t.Fatalf("proxy for localhost should be bypassed, got %v", got)
	}
	if got, _ := pf(mk("node.internal")); got != nil {
		t.Fatalf("proxy for *.internal should be bypassed, got %v", got)
	}
	if got, _ := pf(mk("127.0.0.1")); got != nil {
		t.Fatalf("proxy for loopback should be bypassed, got %v", got)
	}
}

// TestProxyWildcardRequiresDotBoundary is the review's S6 regression: a bypass
// wildcard must require a dot boundary so `*example.com` does not match
// `badexample.com`.
func TestProxyWildcardRequiresDotBoundary(t *testing.T) {
	pf := proxyFunc("http://proxy:8080", []string{"*.example.com", "*internal"})
	mk := func(host string) *http.Request {
		r, _ := http.NewRequest(http.MethodGet, "https://"+host+"/x", nil)
		return r
	}
	// A subdomain of example.com is bypassed.
	if got, _ := pf(mk("a.example.com")); got != nil {
		t.Fatalf("a.example.com should be bypassed")
	}
	// The bare domain is bypassed too.
	if got, _ := pf(mk("example.com")); got != nil {
		t.Fatalf("example.com should be bypassed")
	}
	// A name that merely ends in "example.com" without a dot boundary is NOT
	// bypassed (S6).
	if got, _ := pf(mk("badexample.com")); got == nil {
		t.Fatalf("badexample.com must NOT be bypassed by *.example.com")
	}
	// A bare `*internal` is exact-only: it bypasses "internal" but not "xinternal".
	if got, _ := pf(mk("internal")); got != nil {
		t.Fatalf("internal should be bypassed by *internal")
	}
	if got, _ := pf(mk("xinternal")); got == nil {
		t.Fatalf("xinternal must NOT be bypassed by *internal")
	}
}

func TestProxyRoutesThroughProxy(t *testing.T) {
	var seen int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&seen, 1)
		io.WriteString(w, "proxied")
	}))
	defer proxy.Close()
	opts := Options{
		ProxyURL:        proxy.URL,
		ResponseTimeout: 2 * time.Second,
		Retry:           RetryOptions{MaxRetries: 1, BaseBackoff: time.Millisecond, MaxBackoff: time.Millisecond},
	}
	c, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	req, _ := http.NewRequest(http.MethodGet, "http://example.invalid/path", nil)
	resp, err := c.Do(context.Background(), req)
	if err != nil {
		t.Fatalf("Do via proxy: %v", err)
	}
	defer resp.Body.Close()
	if atomic.LoadInt32(&seen) == 0 {
		t.Fatalf("proxy was not reached")
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "proxied" {
		t.Fatalf("body = %q", body)
	}
}

func TestBackoffRange(t *testing.T) {
	b := newBackoff(RetryOptions{BaseBackoff: 10 * time.Millisecond, MaxBackoff: 100 * time.Millisecond, Jitter: 0.2})
	for i := 0; i < 20; i++ {
		d := b.delay(5) // 10ms << 5 = 320ms > max -> capped at 100ms
		if d < 0 || d > 100*time.Millisecond {
			t.Fatalf("delay = %v out of range", d)
		}
	}
}
