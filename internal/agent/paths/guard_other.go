//go:build !windows

package paths

// NewGuard returns the non-Windows Guard implementation, which is a no-op besides
// directory creation (it does not attempt ACL hardening on Linux).
func NewGuard(GuardOptions) Guard {
	return &noopGuard{}
}
