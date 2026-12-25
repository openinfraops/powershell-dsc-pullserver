// Package certstore creates/finds/rotates the agent certificate (RSA, both
// EKUs, non-exportable legacy CSP key) and provides a crypto.Signer for mTLS.
// Windows-only; the stub lives in _other.go (WP5).
package certstore
