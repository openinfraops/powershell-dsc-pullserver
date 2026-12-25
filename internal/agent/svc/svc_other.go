//go:build !windows

package svc

import (
	"context"
	"errors"
)

// Run is unsupported off Windows (there is no Linux agent). It exists only so
// the Linux CI job compiles.
func Run(name string, run func(ctx context.Context) error, onFailure func(error)) error {
	return errors.New("svc.Run is unsupported on this platform")
}
