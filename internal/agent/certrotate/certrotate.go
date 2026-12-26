// Package certrotate replaces the certificate of an enrolled node when the server asks
// for it (MS-DSCPM 3.12).
//
// The server accepts a new certificate only from a connection made with the current one,
// and from then on it refuses the current one. An answer can be lost, and the agent can
// stop at any point: the state file says how far the exchange went, and the certificate
// that the server still accepts tells the rest (see Resolve).
package certrotate

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/certstore"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/dscpm"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/mofstore"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// Rotator holds what a rotation needs.
type Rotator struct {
	State *state.Store
	Certs *certstore.Store
	// Client returns a client that presents this certificate on a new connection.
	Client func(certstore.Identity) (*dscpm.Client, error)
	// Import and Remove change the Windows store, where the LCM reads its keys.
	Import func(certstore.Identity) error
	Remove func(thumbprint string) error
}

// Rotate gives a new certificate to the server and starts to use it. It reports whether
// the certificate of the agent changed.
func (r *Rotator) Rotate(ctx context.Context) (bool, error) {
	if changed, err := r.Resolve(ctx); changed || err != nil {
		return changed, err
	}
	st, err := r.State.Load()
	if err != nil {
		return false, err
	}
	current, err := r.Certs.Current()
	if err != nil {
		return false, err
	}
	next, err := r.next()
	if err != nil {
		return false, err
	}
	// Before the server knows it: once it does, there is no way back.
	if err := r.Import(next); err != nil {
		return false, fmt.Errorf("put the new certificate in the Windows store: %w", err)
	}
	if err := r.setPhase(state.RotationSent); err != nil {
		return false, err
	}
	client, err := r.Client(current)
	if err != nil {
		return false, err
	}
	if _, err := client.CertificateRotation(ctx, st.AgentID, CertInfo(next.Cert)); err != nil {
		// A retried request is refused when only the first answer was lost.
		changed, rerr := r.Resolve(ctx)
		if changed {
			return true, rerr
		}
		return false, errors.Join(err, rerr)
	}
	return true, r.accepted(ctx, current, next)
}

// next returns the certificate prepared by an attempt that failed, or a new one.
func (r *Rotator) next() (certstore.Identity, error) {
	store := r.Certs.Next()
	if id, err := store.Load(); err == nil && id.CanEncrypt() && !store.NeedsRenewal(id) {
		return id, nil
	}
	id, err := store.New()
	if err != nil {
		return certstore.Identity{}, err
	}
	return id, store.Save(id)
}

// Resolve ends a rotation that was interrupted. Without one it does nothing and does not
// use the network. It reports whether the certificate of the agent changed.
func (r *Rotator) Resolve(ctx context.Context) (bool, error) {
	st, err := r.State.Load()
	if err != nil {
		return false, err
	}
	switch st.Rotation {
	case state.RotationAccepted:
		return true, r.Finish()
	case state.RotationSent:
	default:
		return false, nil
	}
	current, err := r.Certs.Current()
	if err != nil {
		return false, err
	}
	known, err := r.known(ctx, st, current)
	if err != nil {
		return false, fmt.Errorf("ask the server which certificate it knows: %w", err)
	}
	if known {
		return false, r.setPhase("") // the server did not take the new one
	}
	next, err := r.Certs.Next().Load()
	if err != nil {
		return false, fmt.Errorf("the server refuses the certificate and the new one cannot be read: %w", err)
	}
	known, err = r.known(ctx, st, next)
	if err != nil {
		return false, fmt.Errorf("ask the server which certificate it knows: %w", err)
	}
	if !known {
		return false, errors.New("the server refuses both the current certificate and the new one")
	}
	return true, r.accepted(ctx, current, next)
}

// known reports whether the server accepts the node with this certificate.
func (r *Rotator) known(ctx context.Context, st state.State, id certstore.Identity) (bool, error) {
	client, err := r.Client(id)
	if err != nil {
		return false, err
	}
	statuses := []dscpm.ClientStatus{}
	if len(st.ConfigNames) == 1 {
		if sum := st.Configs[st.ConfigNames[0]].Checksum; sum != "" {
			statuses = append(statuses, dscpm.ClientStatus{Checksum: sum, ChecksumAlgorithm: "SHA-256"})
		}
	}
	_, _, err = client.GetDscAction(ctx, st.AgentID, statuses)
	switch dscpm.HTTPStatus(err) {
	case http.StatusUnauthorized, http.StatusForbidden:
		return false, nil
	}
	return err == nil, err
}

// accepted records that the server took next, and makes it the certificate of the agent.
func (r *Rotator) accepted(ctx context.Context, current, next certstore.Identity) error {
	var older string
	var st state.State
	if err := r.State.Update(func(s *state.State) error {
		older = s.FormerCert.Thumbprint
		s.Rotation = state.RotationAccepted
		if err := Adopt(s, current, next); err != nil {
			return err
		}
		st = *s
		return nil
	}); err != nil {
		return err
	}
	if err := r.Finish(); err != nil {
		return err
	}
	// The server learns the certificate itself, with which it encrypts, from the first
	// connection that uses it. If this one fails the next refresh does it.
	_, _ = r.known(ctx, st, next)
	if older != "" && older != st.FormerCert.Thumbprint {
		return r.Remove(older)
	}
	return nil
}

// Finish ends a rotation that the server accepted: only files are left to change. It can
// be done again after a stop in the middle. Otherwise it does nothing.
func (r *Rotator) Finish() error {
	st, err := r.State.Load()
	if err != nil || st.Rotation != state.RotationAccepted {
		return err
	}
	store := r.Certs.Next()
	next, err := store.Load()
	switch {
	case err == nil:
		if err := r.Certs.Save(next); err != nil {
			return err
		}
	default:
		// Already moved, unless the certificate in use is not the one adopted.
		if id, cerr := r.Certs.Load(); cerr != nil || id.Cert.Thumbprint != st.WindowsCert {
			return fmt.Errorf("the new certificate cannot be read: %w", err)
		}
	}
	if err := r.setPhase(""); err != nil {
		return err
	}
	return store.Remove()
}

func (r *Rotator) setPhase(phase string) error {
	return r.State.Update(func(s *state.State) error { s.Rotation = phase; return nil })
}

// Adopt records in s that next replaces current. The former certificate stays in the
// Windows store, because the applied configuration can still be encrypted for it. The
// signatures of the applied configurations are made again with the new key.
func Adopt(s *state.State, current, next certstore.Identity) error {
	if s.WindowsCert != "" && s.WindowsCert == current.Cert.Thumbprint {
		s.FormerCert = state.CertRef{Thumbprint: current.Cert.Thumbprint, Serial: current.Serial().Text(16)}
	}
	s.WindowsCert = next.Cert.Thumbprint
	before, after := Signer(current), Signer(next)
	for name, c := range s.Configs {
		if c.Signature == "" {
			continue
		}
		payload, err := mofstore.MofSignaturePayload(name, c.Checksum, s.AgentID)
		if err != nil || !before.Verify(payload, c.Signature) {
			continue // it stays invalid, and is reported as such
		}
		if c.Signature, err = after.Sign(payload); err != nil {
			return err
		}
		s.Configs[name] = c
	}
	return nil
}

// Signer returns the signer of the applied configurations for this certificate.
func Signer(id certstore.Identity) mofstore.MofSigner {
	return mofstore.NewMofSigner(id.Key(), id.X509())
}

// CertInfo returns what the server is told of a certificate.
func CertInfo(c certstore.Cert) dscpm.CertInfo {
	return dscpm.CertInfo{
		Thumbprint: c.Thumbprint, Subject: c.Subject, Issuer: c.Issuer,
		NotBefore: c.NotBefore, NotAfter: c.NotAfter,
		PublicKey: c.PublicKey, KeyAlgorithm: c.KeyAlgorithm,
	}
}
