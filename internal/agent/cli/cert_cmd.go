package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/certrotate"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/certstore"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/logx"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/psrun"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// certTimeout bounds agent-certificate.ps1.
const certTimeout = 5 * time.Minute

// runCert exposes "cert install", a step of the deployment.
func (a *App) runCert(args []string) int {
	renew := len(args) == 2 && args[1] == "--renew"
	if len(args) == 0 || args[0] != "install" || (len(args) > 1 && !renew) {
		fmt.Fprintln(a.Stderr, "usage: dsc-agent cert install [--renew]")
		return 2
	}
	if err := a.installCert(renew); err != nil {
		a.errorf("cert install: %v", err)
		return 1
	}
	return 0
}

// installCert puts the agent certificate in the Windows store, where the LCM needs it
// to decrypt the credentials of a MOF. A certificate of an older agent cannot encrypt:
// it is replaced, like one that expires soon, when the server does not know it yet, or
// when the caller registers the node again next (renew). Otherwise it is kept, because
// the server would refuse another one. A new certificate is written only once Windows has it.
func (a *App) installCert(renew bool) error {
	certs := a.certStore()
	if err := (&certrotate.Rotator{State: a.stateStore(), Certs: certs}).Finish(); err != nil {
		return fmt.Errorf("end the certificate rotation: %w", err)
	}
	st, err := a.stateStore().Load()
	if err != nil {
		return fmt.Errorf("load state: %w", err)
	}
	id, err := certs.Current()
	if err != nil {
		return err
	}
	replace := (!id.CanEncrypt() || certs.NeedsRenewal(id)) && (renew || !st.Enrolled)
	if !id.CanEncrypt() && !replace {
		a.errorf("cert install: warning: the certificate of this node was made by an older agent and cannot protect credentials. " +
			"To replace it, run install.ps1 again with -KeyFile.")
		return nil
	}
	old := id
	if replace {
		if id, err = certs.New(); err != nil {
			return err
		}
	}
	if err := a.importCert(id); err != nil {
		return err
	}
	if err := a.stateStore().Update(func(s *state.State) error {
		if !replace {
			s.WindowsCert = id.Cert.Thumbprint
			return nil
		}
		s.Rotation = "" // the registration that follows replaces it
		if err := certrotate.Adopt(s, old, id); err != nil {
			return err
		}
		if s.Enrolled {
			// The server still knows the old certificate. If it cannot be reached now,
			// the service must register again with the pending key.
			s.Enrolled, s.Enrolment = false, "pending"
		}
		return nil
	}); err != nil {
		return fmt.Errorf("record the certificate: %w", err)
	}
	if replace {
		if err := certs.Save(id); err != nil {
			return err
		}
	}
	fmt.Fprintf(a.Stdout, "the agent certificate %s is in LocalMachine\\My\n", id.Cert.Thumbprint)
	return nil
}

// importCert hands the certificate and its key to the script in a file of the protected
// directory, deleted at once.
func (a *App) importCert(id certstore.Identity) (err error) {
	data, err := id.WindowsImport()
	if err != nil {
		return err
	}
	dir := a.protectedScriptDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("protected directory: %w", err)
	}
	f, err := os.CreateTemp(dir, "cert-*.json") // mode 0600
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.Remove(f.Name())) }()
	_, werr := f.Write(data)
	if err := errors.Join(werr, f.Close()); err != nil {
		return fmt.Errorf("write the import file: %w", err)
	}
	return a.windowsCert("-ImportFile", f.Name())
}

// removeWindowsCert removes every certificate that the agent put in the Windows store.
func (a *App) removeWindowsCert() error {
	st, err := a.stateStore().Load()
	if err != nil {
		return err
	}
	list := []string{st.WindowsCert, st.FormerCert.Thumbprint}
	if next, err := a.certStore().Next().Load(); err == nil {
		list = append(list, next.Cert.Thumbprint)
	}
	for _, thumbprint := range list {
		if thumbprint == "" {
			continue
		}
		if err := a.windowsCert("-Remove", thumbprint); err != nil {
			return err
		}
	}
	return a.stateStore().Update(func(s *state.State) error {
		s.WindowsCert, s.FormerCert, s.Rotation = "", state.CertRef{}, ""
		return nil
	})
}

// windowsCert runs agent-certificate.ps1.
func (a *App) windowsCert(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), certTimeout)
	defer cancel()
	if a.WindowsCert != nil {
		return a.WindowsCert(ctx, args...)
	}
	r := psrun.New(certTimeout)
	r.SetScriptDir(a.protectedScriptDir())
	res, err := r.Run(ctx, psrun.Script{Name: "agent-certificate", Args: args})
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("script agent-certificate exited with code %d: %s", res.ExitCode, logx.Escape(string(res.Stderr)))
	}
	return nil
}
