package cli

import (
	"context"
	"crypto/tls"
	"math/big"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/certrotate"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/certstore"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/dscpm"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/engine"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/logx"
)

// oneCert presents always the same certificate, whatever the store has now.
type oneCert struct{ id certstore.Identity }

func (c oneCert) Provision() (tls.Certificate, error) { return c.id.TLS(), nil }

func (a *App) rotator(cfg config.Config) *certrotate.Rotator {
	return &certrotate.Rotator{
		State:  a.stateStore(),
		Certs:  a.certStore(),
		Client: func(id certstore.Identity) (*dscpm.Client, error) { return newClient(cfg, oneCert{id}) },
		Import: a.importCert,
		Remove: func(thumbprint string) error { return a.windowsCert("-Remove", thumbprint) },
	}
}

// refresh runs a refresh of the engine, and replaces the certificate of the node when
// the server asks for it.
func (a *App) refresh(ctx context.Context, eng *engine.Engine, logger *logx.Logger) error {
	r := a.rotator(eng.Config)
	// First, because the server would refuse the node.
	changed, err := r.Resolve(ctx)
	a.rotated(eng, logger, changed, err)

	runErr := eng.Run(ctx)
	if a.client.RotationRequested() {
		changed, err := r.Rotate(ctx)
		a.rotated(eng, logger, changed, err)
	} else {
		a.warnExpiring(logger)
	}
	return runErr
}

// rotated logs the end of a rotation. The engine is built again: it has the former key
// and connections made with the former certificate.
func (a *App) rotated(eng *engine.Engine, logger *logx.Logger, changed bool, err error) {
	if err != nil {
		logger.Event(logx.EventCertProblem, logx.LevelError, "cert", "certificate problem: the rotation did not end", map[string]any{"error": logx.Escape(err.Error())})
	}
	if !changed {
		return
	}
	if fresh, err := a.newEngine(logger); err != nil {
		logger.Event(logx.EventCertProblem, logx.LevelError, "cert", "certificate problem: restart the service", map[string]any{"error": logx.Escape(err.Error())})
	} else {
		*eng = *fresh
	}
	if id, err := a.certStore().Current(); err == nil {
		logger.Event(logx.EventCertRotated, logx.LevelInfo, "cert", "certificate rotated", map[string]any{"thumbprint": id.Cert.Thumbprint, "not_after": id.Cert.NotAfter})
	}
}

// warnExpiring says once a day that the certificate ends soon and that the server does
// not ask for another one. The agent cannot decide: the server would refuse it.
func (a *App) warnExpiring(logger *logx.Logger) {
	id, err := a.certStore().Current()
	if err != nil || !a.certStore().NeedsRenewal(id) || time.Since(a.expiryWarned) < 24*time.Hour {
		return
	}
	a.expiryWarned = time.Now()
	logger.Event(logx.EventCertProblem, logx.LevelWarn, "cert", "the certificate expires soon and the server does not ask for a new one: enable the certificate rotation on the server",
		map[string]any{"not_after": id.Cert.NotAfter})
}

// credentialKey makes the LCM decrypt with the certificate that the MOF was encrypted
// for: the one of the agent, or its former one until the server has compiled again. The
// LCM changes only then, because it also reads the configuration it applied before.
func (a *App) credentialKey(ctx context.Context, mof []byte) error {
	st, err := a.stateStore().Load()
	if err != nil {
		return err
	}
	if st.WindowsCert == "" {
		return nil // installed before the credentials: the LCM has its own certificate
	}
	id, err := a.certStore().Current()
	if err != nil {
		return err
	}
	serials := []*big.Int{id.Serial()}
	thumbprints := []string{id.Cert.Thumbprint}
	if former, ok := new(big.Int).SetString(st.FormerCert.Serial, 16); ok {
		serials, thumbprints = append(serials, former), append(thumbprints, st.FormerCert.Thumbprint)
	}
	i, err := engine.CredentialReader(mof, serials)
	if err != nil || i < 0 {
		return err
	}
	return a.lcmManager().Neutralise(ctx, thumbprints[i])
}
