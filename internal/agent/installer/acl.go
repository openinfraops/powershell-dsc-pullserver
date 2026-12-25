package installer

import (
	"fmt"
	"os"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/restrict"
)

// AclHardener applies and verifies the restrictive ACLs the agent needs. Keep
// it behind an interface (brief WP11 "ACL logic behind an interface") so the
// directory setup and its fail-closed verification can be unit-tested off
// Windows; the real implementation delegates to the `restrict` package (no-op
// stubs off Windows), and a test injects a fake.
type AclHardener interface {
	Dir(path string) error
	VerifyDir(path string) error
	File(path string) error
	VerifyFile(path string) error
}

// realAcl is the production AclHardener backed by the Windows restrict package.
type realAcl struct{}

func (realAcl) Dir(path string) error        { return restrict.Dir(path) }
func (realAcl) VerifyDir(path string) error  { return restrict.VerifyDir(path) }
func (realAcl) File(path string) error       { return restrict.File(path) }
func (realAcl) VerifyFile(path string) error { return restrict.VerifyFile(path) }

// ensureDirsWithAcl creates and hardens the protected directories, then verifies
// the ACLs that were applied (read-back) so a failed/partial hardening is
// detected rather than assumed (WP11). It fails closed: any apply or verify
// error aborts install. The config file, when present, is hardened and verified
// too (WP11 refines configs to Administrators read-only).
func ensureDirsWithAcl(opts Options, acl AclHardener) error {
	for _, d := range []string{opts.ProgramDir, opts.DataDir, opts.WorkDir, opts.LogDir} {
		if d == "" {
			continue
		}
		if err := os.MkdirAll(d, 0o700); err != nil {
			return fmt.Errorf("install: create %s: %w", d, err)
		}
		if err := acl.Dir(d); err != nil {
			return fmt.Errorf("install: ACL %s: %w", d, err)
		}
		if err := acl.VerifyDir(d); err != nil {
			return fmt.Errorf("install: verify ACL %s: %w", d, err)
		}
	}
	if opts.ConfigPath != "" {
		if _, err := os.Stat(opts.ConfigPath); err == nil {
			if err := acl.File(opts.ConfigPath); err != nil {
				return fmt.Errorf("install: ACL %s: %w", opts.ConfigPath, err)
			}
			if err := acl.VerifyFile(opts.ConfigPath); err != nil {
				return fmt.Errorf("install: verify ACL %s: %w", opts.ConfigPath, err)
			}
		}
	}
	return nil
}
