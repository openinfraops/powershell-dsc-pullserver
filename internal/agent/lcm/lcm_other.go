//go:build !windows

package lcm

import "context"

// newPlatformManager returns a stub on non-Windows platforms. The dsc-agent is
// Windows-only; this keeps the agent testable and cross-compilable.
func newPlatformManager(string) Manager {
	return &unsupported{}
}

type unsupported struct{}

func (u *unsupported) Read(ctx context.Context) (Settings, error) {
	return Settings{}, ErrUnsupported
}

func (u *unsupported) Neutralise(ctx context.Context, certificateID string) error {
	return ErrUnsupported
}

func (u *unsupported) Clean(ctx context.Context, backupDir string) (Cleaned, error) {
	return Cleaned{}, ErrUnsupported
}

func (u *unsupported) Restore(ctx context.Context, prev Settings) error {
	return ErrUnsupported
}
