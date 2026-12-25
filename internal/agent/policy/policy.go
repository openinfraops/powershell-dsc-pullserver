// Package policy defines the PolicySource interface and the policy
// implementations: LocalFilePolicy now, ServerPolicy later (stub) (WP5).
package policy

import (
	"context"
	"errors"
	"os"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/config"
)

// ErrNotImplemented is returned by a policy source that is not yet wired to a
// real provider (currently ServerPolicy).
var ErrNotImplemented = errors.New("policy: not implemented yet")

// Source resolves the effective agent policy. The engine and scheduler call
// Resolve to get the current refresh/consistency/reboot settings, so a policy
// can be changed (or served by the server) without restarting the service.
type Source interface {
	Resolve(ctx context.Context) (config.Policy, error)
}

// LocalFile reads the policy from the agent config file. When the file is
// absent the config defaults (the LCM defaults) are returned.
type LocalFile struct {
	Path string
}

// Resolve loads the config file and returns its Policy section.
func (l *LocalFile) Resolve(ctx context.Context) (config.Policy, error) {
	cfg, err := config.Load(l.Path)
	if err != nil {
		if os.IsNotExist(err) {
			return config.Default().Policy, nil
		}
		return config.Policy{}, err
	}
	return cfg.Policy, nil
}

// Server is a placeholder for a policy served by the pull server. It is not
// wired yet (WP5); calling Resolve returns ErrNotImplemented so the caller can
// fall back to the local file policy.
type Server struct{}

// Resolve returns ErrNotImplemented until the server policy is specified.
func (s *Server) Resolve(ctx context.Context) (config.Policy, error) {
	return config.Policy{}, ErrNotImplemented
}
