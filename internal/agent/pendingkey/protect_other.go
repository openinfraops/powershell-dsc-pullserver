//go:build !windows

package pendingkey

import "errors"

// unsupportedProtector is the non-Windows stub. It exists only so unit tests and
// the Linux CI job compile; there is no Linux agent.
type unsupportedProtector struct{}

// Protect is not supported off Windows.
func (unsupportedProtector) Protect([]byte) ([]byte, error) {
	return nil, errors.New("enrolment: machine DPAPI is unsupported on this platform")
}

// Unprotect is not supported off Windows.
func (unsupportedProtector) Unprotect([]byte) ([]byte, error) {
	return nil, errors.New("enrolment: machine DPAPI is unsupported on this platform")
}

// NewMachineProtector returns the non-Windows stub protector.
func NewMachineProtector() Protector { return unsupportedProtector{} }
