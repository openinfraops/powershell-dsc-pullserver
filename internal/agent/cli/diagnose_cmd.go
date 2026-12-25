package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/certstore"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/diag"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/netclient"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/reboot"
)

// runDiagnose runs the read-only D1-D7 diagnostics (brief WP10). It prints one
// JSON document with checks { id, status, summary, details, duration_ms }. It
// always exits 0 unless the diagnostics themselves cannot be gathered.
func (a *App) runDiagnose(args []string) int {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	cfg, err := config.Load(a.ConfigPath)
	if err != nil {
		a.errorf("diagnose: load config: %v", err)
		return 1
	}
	dir := filepath.Dir(a.ConfigPath)

	// Outbound client for the connectivity/clock probes.
	hc, err := netclient.New(netclient.Options{
		ServerURL:        cfg.ServerURL,
		ProxyURL:         cfg.Proxy.URL,
		ProxyBypass:      cfg.Proxy.Bypass,
		CAFile:           filepath.Join(dir, "ca.pem"),
		ConnectTimeout:   20 * time.Second,
		ResponseTimeout:  30 * time.Second,
		MaxResponseBytes: int64(cfg.Policy.MaxDownloadMB) * 1024 * 1024,
		UserAgent:        "dsc-agent",
	})
	if err != nil {
		a.errorf("diagnose: build http client: %v", err)
		return 1
	}

	certs := certstore.NewStore(filepath.Join(dir, "certs"), hostname(), 2048, 365*24*time.Hour, 30)
	lcmMgr := a.lcmManager()
	detector := reboot.NewDetector()

	// Best-effort LCM read to cross-check the certificate thumbprint (D4).
	var expectedThumbprint string
	if s, err := lcmMgr.Read(ctx); err == nil {
		expectedThumbprint = s.CertificateID
	}

	d := diag.Standard(diag.Deps{
		ServerURL:          cfg.ServerURL,
		HTTP:               hc,
		ReadLCM:            lcmMgr.Read,
		GetCert:            certs.Signer,
		ExpectedThumbprint: expectedThumbprint,
		PendingReboot:      detector.Pending,
		Readers:            diag.NewReaderSet(),
		DataDir:            dir,
		AgentProxy:         cfg.Proxy.URL,
		Now:                time.Now,
	})

	rep := d.Run(ctx)
	data, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		a.errorf("diagnose: marshal report: %v", err)
		return 1
	}
	fmt.Fprintln(a.Stdout, string(data))
	return 0
}
