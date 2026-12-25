// Package netclient provides the dsc-agent HTTPS client: proxy from config,
// mTLS via a certificate provider, TLS 1.2 minimum, connect/response timeouts,
// response size limits and bounded retries with jitter.
package netclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)

// ClientCertProvider supplies the client certificate for mTLS. It is called per
// handshake so a rotated certificate is picked up without restarting.
type ClientCertProvider interface {
	Provision() (tls.Certificate, error)
}

// RetryOptions controls retry behaviour.
type RetryOptions struct {
	MaxRetries  int           // additional attempts after the first
	BaseBackoff time.Duration // first retry delay
	MaxBackoff  time.Duration // cap on any single delay
	Jitter      float64       // fraction added/removed (e.g. 0.2)
}

// Options configures the client.
type Options struct {
	ServerURL        string
	ProxyURL         string
	ProxyBypass      []string
	CAFile           string
	ConnectTimeout   time.Duration
	ResponseTimeout  time.Duration
	BodyTimeout      time.Duration
	MaxResponseBytes int64
	UserAgent        string
	CertProvider     ClientCertProvider
	// Transport overrides the built transport (used by tests).
	Transport *http.Transport
	Retry     RetryOptions
}

// default options per the brief (backoff 30s -> double -> cap 15m, 20% jitter).
func (o *Options) withDefaults() {
	if o.ConnectTimeout == 0 {
		o.ConnectTimeout = 30 * time.Second
	}
	if o.ResponseTimeout == 0 {
		o.ResponseTimeout = 60 * time.Second
	}
	if o.MaxResponseBytes == 0 {
		o.MaxResponseBytes = 1 << 20 // 1 MiB default for JSON
	}
	if o.BodyTimeout == 0 {
		o.BodyTimeout = o.bodyTimeout()
	}
	if o.Retry.MaxRetries == 0 {
		o.Retry.MaxRetries = 5
	}
	if o.Retry.BaseBackoff == 0 {
		o.Retry.BaseBackoff = 30 * time.Second
	}
	if o.Retry.MaxBackoff == 0 {
		o.Retry.MaxBackoff = 15 * time.Minute
	}
	if o.Retry.Jitter == 0 {
		o.Retry.Jitter = 0.2
	}
}

// ErrTooLarge is returned when a response exceeds the size limit.
var ErrTooLarge = fmt.Errorf("netclient: response exceeds size limit")

// Client is a hardened HTTP client.
type Client struct {
	hc    *http.Client
	opts  Options
	retry backoff
}

// New builds a Client. The server certificate is always validated (against the
// system roots plus an optional pinned CA file); TLS 1.2 is the minimum.
func New(o Options) (*Client, error) {
	o.withDefaults()
	tr := o.Transport
	if tr == nil {
		var err error
		tr, err = buildTransport(o)
		if err != nil {
			return nil, err
		}
	}
	return &Client{
		hc:    &http.Client{Transport: tr},
		opts:  o,
		retry: newBackoff(o.Retry),
	}, nil
}

// bodyTimeout returns the deadline for reading a response body. It spans the
// whole body so a large module or MOF on a slow link is not killed by a short
// header timeout. When unset it scales with the allowed size at a nominal
// 1 MiB/s, floored at 60 seconds.
func (o Options) bodyTimeout() time.Duration {
	if o.BodyTimeout > 0 {
		return o.BodyTimeout
	}
	// MaxResponseBytes is the maximum body we accept; budget that much read time
	// at 1 MiB/s plus a floor so small bodies still get a generous window.
	miB := o.MaxResponseBytes >> 20
	d := time.Duration(miB) * time.Second
	if d < 60*time.Second {
		d = 60 * time.Second
	}
	return d
}

// Do performs a retried request, setting the User-Agent. The response body is
// unread; call ReadBody to enforce the size limit.
func (c *Client) Do(ctx context.Context, req *http.Request) (*http.Response, error) {
	if c.opts.UserAgent != "" {
		req.Header.Set("User-Agent", c.opts.UserAgent)
	}
	return c.doWithRetry(ctx, req)
}

// doWithRetry retries on transient failures (network errors, 5xx, 429).
func (c *Client) doWithRetry(ctx context.Context, req *http.Request) (*http.Response, error) {
	var lastErr error
	for attempt := 0; ; attempt++ {
		// Clone the request so each attempt has its own body reader.
		r := req.Clone(ctx)
		if req.GetBody != nil {
			b, err := req.GetBody()
			if err != nil {
				return nil, err
			}
			r.Body = b
		}
		// #nosec G704 -- the address is the pull server of the administrator's configuration
		resp, err := c.hc.Do(r)
		if err == nil && !isRetryableStatus(resp.StatusCode) {
			return resp, nil
		}
		if err == nil {
			drain(resp.Body)
			resp.Body.Close()
			lastErr = fmt.Errorf("netclient: status %d", resp.StatusCode)
		} else {
			lastErr = err
		}
		if attempt >= c.opts.Retry.MaxRetries {
			return nil, lastErr
		}
		delay := c.retry.delay(attempt)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
	}
}

func isRetryableStatus(code int) bool {
	return code == http.StatusTooManyRequests || code >= 500
}

func drain(r io.ReadCloser) {
	if r == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(r, 1<<16))
}

// buildTransport creates a hardened transport.
func buildTransport(o Options) (*http.Transport, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	dialer := &net.Dialer{Timeout: o.ConnectTimeout, KeepAlive: 30 * time.Second}
	tr.DialContext = dialer.DialContext
	tr.TLSHandshakeTimeout = o.ConnectTimeout
	// The header timeout bounds the wait for the response headers only. The body
	// read is bounded separately and scales with the allowed size (ReadBody), so a
	// large module or MOF on a slow link is not killed by a short timeout.
	tr.ResponseHeaderTimeout = o.ResponseTimeout
	tr.MaxIdleConns = 10
	tr.IdleConnTimeout = 90 * time.Second

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if o.CAFile != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		pem, err := os.ReadFile(o.CAFile)
		if err != nil {
			return nil, fmt.Errorf("netclient: read CA file: %w", err)
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("netclient: CA file %s contains no valid certs", o.CAFile)
		}
		tlsCfg.RootCAs = pool
	}
	if o.CertProvider != nil {
		provider := o.CertProvider
		tlsCfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			cert, err := provider.Provision()
			if err != nil {
				return nil, err
			}
			return &cert, nil
		}
	}
	tr.TLSClientConfig = tlsCfg
	tr.Proxy = proxyFunc(o.ProxyURL, o.ProxyBypass)
	return tr, nil
}

// ReadBody reads a response body up to the size limit. It enforces a deadline
// that scales with the allowed size (bodyTimeout) so a slow or stalled body is
// cancelled rather than hanging a run, and it fails cleanly on an oversize or
// missing body. On cancel it closes the response body to interrupt a blocked
// read. The caller is still responsible for closing resp.Body.
func (c *Client) ReadBody(ctx context.Context, resp *http.Response) ([]byte, error) {
	limit := c.opts.MaxResponseBytes
	if resp.ContentLength > limit {
		resp.Body.Close()
		return nil, ErrTooLarge
	}
	bodyCtx, cancel := context.WithTimeout(ctx, c.opts.BodyTimeout)
	defer cancel()

	// Close the response body when the deadline fires so a body that never
	// finishes (or a discrete chunk that stalls) cannot hang the run.
	readDone := make(chan struct{})
	go func() {
		select {
		case <-bodyCtx.Done():
			resp.Body.Close()
		case <-readDone:
		}
	}()

	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	close(readDone)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, ErrTooLarge
	}
	return data, nil
}
