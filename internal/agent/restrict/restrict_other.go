//go:build !windows

// Package restrict applies restrictive filesystem ACLs. The non-Windows stub is
// a no-op: there is no Linux agent, and Unix builds rely on 0600 modes set by
// the callers.
package restrict

// File ensures path has an owner-only ACL. No-op off Windows.
func File(path string) error { return nil }

// Dir ensures dir has an owner-only, non-inherited ACL. No-op off Windows.
func Dir(path string) error { return nil }

// VerifyFile is a no-op off Windows.
func VerifyFile(path string) error { return nil }

// VerifyDir is a no-op off Windows.
func VerifyDir(path string) error { return nil }
