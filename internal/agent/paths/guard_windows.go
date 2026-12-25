//go:build windows

package paths

import (
	"fmt"
	"os"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/restrict"
)

// windowsGuard creates a directory and hardens its DACL to SYSTEM and
// Administrators only, disabling inheritance, and verifies it when configured.
type windowsGuard struct {
	verify bool
}

// NewGuard returns the Windows Guard implementation.
func NewGuard(opts GuardOptions) Guard {
	return &windowsGuard{verify: opts.Verify}
}

// Ensure creates the directory and applies the restrictive ACL. When verify is
// set the ACL is read back and checked before Ensure returns (fail closed).
func (g *windowsGuard) Ensure(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("paths: create %s: %w", dir, err)
	}
	if err := restrict.Dir(dir); err != nil {
		return fmt.Errorf("paths: apply ACL on %s: %w", dir, err)
	}
	if g.verify {
		if err := restrict.VerifyDir(dir); err != nil {
			return fmt.Errorf("paths: verify ACL on %s: %w", dir, err)
		}
	}
	return nil
}
