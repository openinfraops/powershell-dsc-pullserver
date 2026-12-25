package paths

import "os"

// Guard ensures a directory exists with the agent's restrictive ACL. On Windows
// it creates the directory and applies the SYSTEM + Administrators-only DACL,
// then verifies it (fail closed). On non-Windows platforms the implementation is
// a no-op (only creates the directory), so the logic can be unit-tested on Linux.
//
// The interface is the seam the brief requires ("an ACL check at creation on
// Windows, behind an interface", task T5): tests inject a no-op and only a real
// Windows install exercises the hardening.
type Guard interface {
	// Ensure creates dir (and parents if needed) and enforces/verifies the ACL.
	Ensure(dir string) error
}

// GuardOptions configures a Guard.
type GuardOptions struct {
	// Verify makes the Windows guard read back and verify the ACL after applying
	// it, so a failed hardening cannot silently pass (brief WP11).
	Verify bool
}

// noopGuard creates a directory and its parents without any ACL work. It is used
// by the engine for per-run directory creation (the install-time ACL on the data
// directory is inherited by children via OICI) and by unit tests on any platform.
type noopGuard struct{}

// NoopGuard returns a Guard that only creates directories. It is the default for
// per-run writes; the hardening Guard (NewGuard) is for the installer.
func NoopGuard() Guard { return &noopGuard{} }

// Ensure creates dir and its parents with a 0700 mode.
func (g *noopGuard) Ensure(dir string) error { return os.MkdirAll(dir, 0o700) }
