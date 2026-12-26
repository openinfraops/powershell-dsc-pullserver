package cli

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/certstore"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/diag"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/dscpm"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/engine"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/enrol"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/lcm"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/logx"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/modules"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/mofstore"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/netclient"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/paths"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/psrun"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/reboot"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/version"
)

// certProvider adapts a certstore.Store (whose Signer returns a tls.Certificate)
// to the netclient.ClientCertProvider interface so the HTTP client can present
// the agent certificate for mTLS (WP5).
type certProvider struct {
	store *certstore.Store
}

func (c *certProvider) Provision() (tls.Certificate, error) {
	tlsCert, _, err := c.store.Signer()
	return tlsCert, err
}

// certSource adapts a certstore.Store to the enrol.CertSource interface so the
// registration payload can carry the node certificate identity (WP4).
type certSource struct {
	store *certstore.Store
}

func (c *certSource) CertInfo() (dscpm.CertInfo, error) {
	cert, err := c.store.Ensure()
	if err != nil {
		return dscpm.CertInfo{}, err
	}
	return dscpm.CertInfo{
		Thumbprint:   cert.Thumbprint,
		Subject:      cert.Subject,
		Issuer:       cert.Issuer,
		NotBefore:    cert.NotBefore,
		NotAfter:     cert.NotAfter,
		PublicKey:    cert.PublicKey,
		KeyAlgorithm: cert.KeyAlgorithm,
	}, nil
}

// buildClient builds the netclient + dscpm client and the certificate store from
// the config. It is shared by newEngine (the run loop) and newEnrolFlow (the
// registration flow) so both use the exact same TLS/proxy/CA settings (F2).
func (a *App) buildClient(cfg config.Config) (*dscpm.Client, *certstore.Store, error) {
	dir := filepath.Dir(a.ConfigPath)
	certs := certstore.NewStore(filepath.Join(dir, "certs"), hostname(), 2048, 365*24*time.Hour, 30)
	hc, err := netclient.New(netclient.Options{
		ServerURL:        cfg.ServerURL,
		ProxyURL:         cfg.Proxy.URL,
		ProxyBypass:      cfg.Proxy.Bypass,
		CAFile:           cfg.ServerCAFile,
		ConnectTimeout:   30 * time.Second,
		ResponseTimeout:  30 * time.Second,
		MaxResponseBytes: int64(cfg.Policy.MaxDownloadMB) * 1024 * 1024,
		UserAgent:        "dsc-agent",
		CertProvider:     &certProvider{store: certs},
	})
	if err != nil {
		return nil, nil, fmt.Errorf("run: build http client: %w", err)
	}
	return dscpm.New(hc, cfg.ServerURL), certs, nil
}

// newEnrolFlow assembles an enrol.Flow from the config, certificate and LCM. It
// is used by the enrolment attempt (enroll and the service retry). The agent id
// comes from the LCM, never from this builder (WP4 / §5).
func (a *App) newEnrolFlow() (*enrol.Flow, error) {
	cfg, err := config.Load(a.ConfigPath)
	if err != nil {
		return nil, fmt.Errorf("enroll: load config: %w", err)
	}
	client, certs, err := a.buildClient(cfg)
	if err != nil {
		return nil, err
	}
	return &enrol.Flow{
		Registrar: client,
		LCM:       a.lcmManager(),
		Certs:     &certSource{store: certs},
		Hostname:  hostname,
		AgentVers: version.Short(),
	}, nil
}

// protectedScriptDir returns the directory the embedded PowerShell scripts are
// written to before execution (review S2). It lives under the agent data
// directory, which is hardened to SYSTEM/Administrators only.
func (a *App) protectedScriptDir() string {
	return filepath.Join(filepath.Dir(a.ConfigPath), "scripts")
}

// newEngine builds the engine and all of its dependencies from the config file
// and the agent data directory. It is the single place that assembles the
// run-time object graph for `dsc-agent run`.
func (a *App) newEngine(logger *logx.Logger) (*engine.Engine, error) {
	cfg, err := config.Load(a.ConfigPath)
	if err != nil {
		return nil, fmt.Errorf("run: load config: %w", err)
	}
	stStore := a.stateStore()
	st, err := stStore.Load()
	if err != nil {
		return nil, fmt.Errorf("run: load state: %w", err)
	}
	if !st.Enrolled || st.AgentID == "" {
		return nil, fmt.Errorf("run: agent is not enrolled (run `dsc-agent enroll`)")
	}

	client, certs, err := a.buildClient(cfg)
	if err != nil {
		return nil, err
	}

	// The executor for the embedded PowerShell scripts (WP6). The scripts are
	// written into the agent's protected directory so a local user cannot replace
	// a script between verification and execution (review S2).
	runner := psrun.New(15 * time.Minute)
	runner.SetScriptDir(a.protectedScriptDir())
	runner.SetVerbose(a.Echo)

	// The on-disk layout (brief §7.4). The MOF target node name is the machine
	// host name. VERIFY(T9): whether this server's MOFs need <computername>.mof or
	// localhost.mof for Start-DscConfiguration -Path.
	work, err := paths.New(filepath.Join(filepath.Dir(a.ConfigPath), "work"), hostname())
	if err != nil {
		return nil, fmt.Errorf("run: build work layout: %w", err)
	}

	eng := engine.New(
		st.AgentID,
		cfg,
		work,
		engine.NewPuller(client),
		engine.NewScripter(runner),
		modules.NewSystemInstaller(cfg.Policy.AllowModuleOverwrite),
		stStore,
		logger,
	)
	eng.Signer = newMofSigner(certs, logger)
	if id, err := certs.Current(); err == nil && st.WindowsCert != "" && st.WindowsCert == id.Cert.Thumbprint {
		eng.CertSerial = id.Serial()
	}
	eng.AgentVers = version.Short()
	eng.Disk = diag.NewReaderSet().Disk
	client.SetSpaceCheck(eng.CheckSpace)
	eng.Reboot = reboot.Machine{}
	eng.LCM = &lcmStater{lcm: a.lcmManager()}
	return eng, nil
}

// newMofSigner returns the signer of the engine. Without one the engine still runs, but
// it says so in every report and trusts no signed configuration (B3).
func newMofSigner(certs *certstore.Store, logger *logx.Logger) mofstore.MofSigner {
	signer, err := buildMofSigner(certs)
	if err != nil {
		logger.Event(logx.EventCertProblem, logx.LevelError, "cert", "certificate problem: no signer for the applied configurations",
			map[string]any{"error": logx.Escape(err.Error())})
		return nil
	}
	return signer
}

// buildMofSigner makes a signer from the agent certificate key: the software key of
// the certificate store until R8.
func buildMofSigner(certs *certstore.Store) (mofstore.MofSigner, error) {
	if certs == nil {
		return nil, errors.New("no certificate store")
	}
	_, key, err := certs.Signer()
	if err != nil {
		return nil, fmt.Errorf("read the private key: %w", err)
	}
	c, err := certs.Ensure()
	if err != nil {
		return nil, fmt.Errorf("read the certificate: %w", err)
	}
	der, err := base64.StdEncoding.DecodeString(c.DER)
	if err != nil {
		return nil, fmt.Errorf("decode the certificate: %w", err)
	}
	xc, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse the certificate: %w", err)
	}
	return mofstore.NewMofSigner(key, xc), nil
}

// lcmStater gives the engine the LCMState a resume waits for.
type lcmStater struct{ lcm lcm.Manager }

func (l *lcmStater) LCMState(ctx context.Context) (string, error) {
	s, err := l.lcm.Read(ctx)
	return s.LCMState, err
}

// hostname returns the machine hostname for the certificate CN.
func hostname() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "localhost"
	}
	return h
}
