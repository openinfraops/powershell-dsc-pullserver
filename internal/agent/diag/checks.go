package diag

import (
	"context"
	"crypto"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/lcm"
)

// Deps carries the injectable dependencies the D1-D7 checks need. nil or zero
// fields disable the corresponding check (it is not added), so a caller can run
// a subset.
type Deps struct {
	// ServerURL is the configured pull-server URL (D3/D7).
	ServerURL string
	// HTTP is the outbound hardened client used for the connectivity and clock
	// probes (D3/D7). It satisfies Doer.
	HTTP Doer
	// ReadLCM reads the LCM settings (D1).
	ReadLCM func(ctx context.Context) (lcm.Settings, error)
	// GetCert returns the agent certificate + key (D4).
	GetCert func() (tls.Certificate, crypto.Signer, error)
	// ExpectedThumbprint is the LCM CertificateID the cert must match (D4).
	ExpectedThumbprint string
	// PendingReboot reports whether the OS has a pending reboot (D5).
	PendingReboot func(ctx context.Context) (bool, error)
	// Readers are the platform readers (proxy/DSC log/disk) (D2/D6/D7).
	Readers ReaderSet
	// DataDir is the agent data directory used for the disk-space check (D7).
	DataDir string
	// AgentProxy is the proxy configured for the agent (D2).
	AgentProxy string
	// Now returns the current time (D7 clock skew). Defaults to time.Now.
	Now func() time.Time
}

// Standard returns a Diagnoser pre-populated with the D1-D7 checks that have
// their dependencies wired. A nil dependency omits that check.
func Standard(d Deps) *Diagnoser {
	diag := New()
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.ReadLCM != nil {
		diag.Add("D1", lcmCheck(d.ReadLCM))
	}
	if d.Readers.Proxy != nil {
		diag.Add("D2", proxyCheck(d.Readers.Proxy, d.AgentProxy))
	}
	diag.Add("D3", connectivityCheck(d.ServerURL, d.HTTP))
	if d.GetCert != nil {
		diag.Add("D4", certCheck(d.GetCert, d.ExpectedThumbprint))
	}
	if d.PendingReboot != nil {
		diag.Add("D5", rebootCheck(d.PendingReboot))
	}
	if d.Readers.EventLog != nil {
		diag.Add("D6", eventLogCheck(d.Readers.EventLog))
	}
	diag.Add("D7", selfCheck(d))
	return diag
}

// lcmCheck reports the LCM settings and state (D1).
func lcmCheck(read func(ctx context.Context) (lcm.Settings, error)) Probe {
	return func(ctx context.Context) (Result, error) {
		s, err := read(ctx)
		if err != nil {
			return Result{ID: "D1", Status: StatusFail, Summary: "unable to read LCM", Details: err.Error()}, nil
		}
		detail := fmt.Sprintf("mode=%s refresh=%s cert=%s", s.ConfigurationMode, s.RefreshMode, s.CertificateID)
		return Result{ID: "D1", Status: StatusOK, Summary: "LCM settings read", Details: detail}, nil
	}
}

// proxyCheck compares the machine WinHTTP, SYSTEM per-user and agent proxy
// sources (D2).
func proxyCheck(r ProxyReader, agentProxy string) Probe {
	return func(ctx context.Context) (Result, error) {
		facts, err := r.Read(ctx)
		if err != nil {
			return Result{ID: "D2", Status: StatusWarn, Summary: "proxy sources unavailable", Details: err.Error()}, nil
		}
		facts.Agent = agentProxy
		if facts.WinHTTP != "" && facts.PerUser != "" && facts.WinHTTP != facts.PerUser {
			return Result{ID: "D2", Status: StatusWarn, Summary: "proxy sources differ",
				Details: fmt.Sprintf("winhttp=%q per_user=%q agent=%q", facts.WinHTTP, facts.PerUser, facts.Agent)}, nil
		}
		if facts.WinHTTP == "" && facts.PerUser == "" && agentProxy == "" {
			return Result{ID: "D2", Status: StatusOK, Summary: "no proxy configured", Details: "all sources empty"}, nil
		}
		return Result{ID: "D2", Status: StatusOK, Summary: "proxy configured",
			Details: fmt.Sprintf("winhttp=%q per_user=%q agent=%q", facts.WinHTTP, facts.PerUser, facts.Agent)}, nil
	}
}

// connectivityCheck reports server reachability and the first failure class
// (DNS/TCP/TLS/proxy/HTTP), D3.
func connectivityCheck(serverURL string, hc Doer) Probe {
	return func(ctx context.Context) (Result, error) {
		if serverURL == "" {
			return Result{ID: "D3", Status: StatusFail, Summary: "server_url is empty", Details: "no server to reach"}, nil
		}
		if hc == nil {
			return Result{ID: "D3", Status: StatusWarn, Summary: "no http client", Details: "connectivity not checked"}, nil
		}
		u, err := url.Parse(serverURL)
		if err != nil {
			return Result{ID: "D3", Status: StatusFail, Summary: "server_url invalid", Details: err.Error()}, nil
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return Result{ID: "D3", Status: StatusFail, Summary: "connectivity failed", Details: err.Error()}, nil
		}
		resp, err := hc.Do(ctx, req)
		if err != nil {
			return Result{ID: "D3", Status: StatusFail, Summary: "server unreachable", Details: err.Error()}, nil
		}
		if resp.Body != nil {
			resp.Body.Close()
		}
		if resp.StatusCode >= 500 {
			return Result{ID: "D3", Status: StatusFail, Summary: "server error", Details: fmt.Sprintf("HTTP %d", resp.StatusCode)}, nil
		}
		return Result{ID: "D3", Status: StatusOK, Summary: "server reachable", Details: fmt.Sprintf("HTTP %d", resp.StatusCode)}, nil
	}
}

// certCheck verifies the agent encryption certificate (D4): present, RSA, not
// expired, valid Document Encryption+Client Auth EKUs, and (when expected) the
// thumbprint matches the LCM CertificateID.
func certCheck(get func() (tls.Certificate, crypto.Signer, error), expected string) Probe {
	return func(ctx context.Context) (Result, error) {
		cert, signer, err := get()
		if err != nil {
			return Result{ID: "D4", Status: StatusFail, Summary: "certificate unavailable", Details: err.Error()}, nil
		}
		if signer == nil {
			return Result{ID: "D4", Status: StatusFail, Summary: "certificate has no private key", Details: "private key not readable"}, nil
		}
		if len(cert.Certificate) == 0 {
			return Result{ID: "D4", Status: StatusFail, Summary: "empty certificate chain", Details: "no leaf certificate"}, nil
		}
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return Result{ID: "D4", Status: StatusFail, Summary: "certificate unparseable", Details: err.Error()}, nil
		}
		now := time.Now()
		if now.Before(leaf.NotBefore) {
			return Result{ID: "D4", Status: StatusFail, Summary: "certificate not yet valid", Details: leaf.NotBefore.UTC().Format(time.RFC3339)}, nil
		}
		if now.After(leaf.NotAfter) {
			return Result{ID: "D4", Status: StatusFail, Summary: "certificate expired", Details: leaf.NotAfter.UTC().Format(time.RFC3339)}, nil
		}
		if leaf.PublicKeyAlgorithm != x509.RSA {
			return Result{ID: "D4", Status: StatusWarn, Summary: "certificate is not RSA", Details: leaf.PublicKeyAlgorithm.String()}, nil
		}
		thumb := thumbprint(leaf)
		if expected != "" && !strings.EqualFold(thumb, expected) {
			return Result{ID: "D4", Status: StatusWarn,
				Summary: "certificate thumbprint differs from the LCM CertificateID",
				Details: fmt.Sprintf("cert=%s lcm=%s", thumb, expected)}, nil
		}
		ekus := describeEKUs(leaf)
		if !strings.Contains(ekus, "documentEncryption") {
			return Result{ID: "D4", Status: StatusWarn, Summary: "the certificate cannot protect credentials: run install.ps1 again with -KeyFile", Details: ekus}, nil
		}
		return Result{ID: "D4", Status: StatusOK, Summary: "certificate valid",
			Details: fmt.Sprintf("thumbprint=%s expires=%s %s", thumb, leaf.NotAfter.UTC().Format(time.RFC3339), ekus)}, nil
	}
}

// thumbprint returns the SHA-1 thumbprint of the certificate as uppercase hex
// without separators, matching the LCM CertificateID format.
func thumbprint(c *x509.Certificate) string {
	h := sha1.Sum(c.Raw)
	return strings.ToUpper(hex.EncodeToString(h[:]))
}

// ekuNames and ekuOIDNames name the extended key usages. They are tables because the
// String method of x509.ExtKeyUsage does not exist in every Go version we build with.
var (
	ekuNames = map[x509.ExtKeyUsage]string{
		x509.ExtKeyUsageAny:             "any",
		x509.ExtKeyUsageServerAuth:      "serverAuth",
		x509.ExtKeyUsageClientAuth:      "clientAuth",
		x509.ExtKeyUsageCodeSigning:     "codeSigning",
		x509.ExtKeyUsageEmailProtection: "emailProtection",
		x509.ExtKeyUsageTimeStamping:    "timeStamping",
		x509.ExtKeyUsageOCSPSigning:     "ocspSigning",
	}
	ekuOIDNames = map[string]string{"1.3.6.1.4.1.311.80.1": "documentEncryption"}
)

// describeEKUs renders the certificate's extended key usages.
func describeEKUs(c *x509.Certificate) string {
	if len(c.ExtKeyUsage) == 0 && len(c.UnknownExtKeyUsage) == 0 {
		return ""
	}
	var parts []string
	for _, e := range c.ExtKeyUsage {
		name, ok := ekuNames[e]
		if !ok {
			name = fmt.Sprintf("usage:%d", int(e))
		}
		parts = append(parts, name)
	}
	for _, e := range c.UnknownExtKeyUsage {
		oid := e.String()
		name, ok := ekuOIDNames[oid]
		if !ok {
			name = "oid:" + oid
		}
		parts = append(parts, name)
	}
	return "ekus=" + strings.Join(parts, ",")
}

// rebootCheck reports whether a reboot is pending (D5).
func rebootCheck(pending func(ctx context.Context) (bool, error)) Probe {
	return func(ctx context.Context) (Result, error) {
		p, err := pending(ctx)
		if err != nil {
			return Result{ID: "D5", Status: StatusWarn, Summary: "reboot state unavailable", Details: err.Error()}, nil
		}
		if p {
			return Result{ID: "D5", Status: StatusWarn, Summary: "reboot pending", Details: "a reboot is requested by the OS"}, nil
		}
		return Result{ID: "D5", Status: StatusOK, Summary: "no reboot pending", Details: "none"}, nil
	}
}

// eventLogCheck reports recent DSC operational errors (D6).
func eventLogCheck(r EventLogReader) Probe {
	return func(ctx context.Context) (Result, error) {
		msgs, err := r.Read(ctx, 5)
		if err != nil {
			return Result{ID: "D6", Status: StatusWarn, Summary: "DSC log unavailable", Details: err.Error()}, nil
		}
		if len(msgs) == 0 {
			return Result{ID: "D6", Status: StatusOK, Summary: "no recent DSC errors", Details: "0 error events"}, nil
		}
		return Result{ID: "D6", Status: StatusWarn, Summary: fmt.Sprintf("%d recent DSC error(s)", len(msgs)),
			Details: strings.Join(msgs, "\n")}, nil
	}
}

// selfCheck reports the agent self-check (D7): a valid config, a bounded clock
// skew against the server, and sufficient free disk space.
func selfCheck(d Deps) Probe {
	return func(ctx context.Context) (Result, error) {
		var parts []string
		status := StatusOK

		if d.ServerURL == "" {
			status = StatusWarn
			parts = append(parts, "server_url empty")
		} else {
			parts = append(parts, "config valid")
		}

		// Clock skew against the server Date header (best-effort).
		if hc := d.HTTP; hc != nil && d.ServerURL != "" {
			if u, err := url.Parse(d.ServerURL); err == nil {
				if req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil); err == nil {
					if resp, err := hc.Do(ctx, req); err == nil {
						if resp.Body != nil {
							resp.Body.Close()
						}
						if h := resp.Header.Get("Date"); h != "" {
							if t, err := http.ParseTime(h); err == nil {
								skew := d.Now().Sub(t)
								if skew < 0 {
									skew = -skew
								}
								if skew > 5*time.Minute {
									status = StatusWarn
									parts = append(parts, fmt.Sprintf("clock skew %s", skew.Round(time.Second)))
								} else {
									parts = append(parts, "clock in sync")
								}
							}
						}
					}
				}
			}
		}

		// Free disk space on the data directory (best-effort).
		if d.Readers.Disk != nil && d.DataDir != "" {
			if free, err := d.Readers.Disk.FreeBytes(d.DataDir); err == nil {
				const minFree = 200 * 1024 * 1024 // 200 MB
				if free < minFree {
					status = StatusWarn
					parts = append(parts, fmt.Sprintf("low disk space (%d MB free)", free/(1024*1024)))
				} else {
					parts = append(parts, fmt.Sprintf("disk ok (%d MB free)", free/(1024*1024)))
				}
			}
		}

		return Result{ID: "D7", Status: status, Summary: "agent self-check", Details: strings.Join(parts, "; ")}, nil
	}
}
