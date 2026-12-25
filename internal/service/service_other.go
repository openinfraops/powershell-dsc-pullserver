//go:build !windows

package service

import (
	"context"
)

// StartWindowsService starts the application as a Windows service.
//
// On non-Windows platforms there is no Windows service (SCM).
// This implementation exists only so the code compiles on all platforms:
// main.go never calls it except in Windows mode (it uses SIGINT/SIGTERM signal
// handling). It therefore runs runFunc directly with a cancelable context,
// just like in non-service mode.
//
// runFunc receives a cancelable context: it is canceled when the program ends.
// runFunc must honor ctx.Done() to cleanly stop its background goroutines
// (scheduled workers, HTTP servers) before returning.
func StartWindowsService(runFunc func(ctx context.Context) error) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	return runFunc(ctx)
}
